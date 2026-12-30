#!/usr/bin/env python3
"""
Topoloji dosyasından Logstash yapılandırması üretir ve doğrular.

  python3 gen_live_config.py kurum/kurum.json out/

Her Logstash node'u için out/<node>/ altında pipelines.yml, intake-*.conf, seal-<port>.conf,
live-es.conf ve seq.rb üretir; ayrıca out/rally-targets.json (Rally yük hedefleri) ve
out/PLAN.txt (SignaP'ta açılacak mühürleme portları, kapasite özeti) yazar.

Kurallar (ihlal edilirse hata verir):
  - (stream, partition) çifti tüm topolojide tek bir intake'e ait olmalı: sıra numarası tek
    bir sıralı worker tarafından verilir.
  - Bir cihaz yalnızca bir intake'e gönderir.
  - Aynı node'da aynı port iki kez kullanılamaz.
"""
import json
import os
import sys

FORMATS = {   # 1. grup = cihaz adı
    "rfc3164": r'^<\d+>\w{3}\s+\d+\s[\d:]+\s(\S+)\s',
    "rfc5424": r'^<\d+>1\s\S+\s(\S+)\s',
    "json-host": r'"host":\{"name":"([^"]+)"',
    "syslog-any": r'^<\d+>(?:1\s\S+\s|\w{3}\s+\d+\s[\d:]+\s)(\S+)\s',
}
HERE = os.path.dirname(os.path.abspath(__file__))
# Logstash verifies SignaP's listener certificate (chain + IP/host in subjectAltName).
TLS_OPTS = ('    ssl_certificate_authorities => ["/etc/logstash/certs/signap-listener.crt"]\n'
            '    ssl_verification_mode => "full"\n')
INTAKE_EPS_WARN = 40000      # tek sıralı intake pipeline için ihtiyatlı üst sınır (ölçülmeli)
SHARD_EPS_WARN = 80000       # tek SignaP mühürleme süreci için ihtiyatlı üst sınır (ölçülmeli)


def ls_string(v):
    return "'" + v.replace("\\", "\\\\").replace("'", "\\'") + "'" if "'" in v else "'" + v + "'"


def main(topo_path, out):
    topo = json.load(open(topo_path))
    if "agent" in topo:
        sys.exit("HATA: bu paket yalnızca syslog portları açar. Agent (ve mevcut bütün hatlar) için: logstash/sunucu/kur.sh")
    if "lanes" in topo:
        from gen_lanes import generate
        os.makedirs(out, exist_ok=True)
        return generate(topo, out, HERE)
    seen_part, seen_dev, shard_eps, errors, warns = {}, {}, {}, [], []
    total = 0
    for node, nd in topo["logstash_nodes"].items():
        ports = set()
        for it in nd["intakes"]:
            if it["port"] in ports:
                errors.append(f"{node}: port {it['port']} iki kez kullanılmış")
            ports.add(it["port"])
            if it["format"] not in FORMATS:
                errors.append(f"{it['name']}: bilinmeyen format {it['format']} ({', '.join(FORMATS)})")
            for dev, p in it["devices"].items():
                key = (it["stream"], int(p))
                if key in seen_part and seen_part[key] != it["name"]:
                    errors.append(f"{it['stream']}:{p} hem {seen_part[key]} hem {it['name']} intake'inde")
                seen_part[key] = it["name"]
                if dev in seen_dev:
                    errors.append(f"cihaz {dev} hem {seen_dev[dev]} hem {it['name']} intake'inde")
                seen_dev[dev] = it["name"]
            eps = int(it.get("eps", 0))
            total += eps
            if eps > INTAKE_EPS_WARN:
                warns.append(f"{it['name']}: {eps} EPS tek sıralı intake için yüksek; cihazları ikiye bölün")
            shard_eps[it["seal_port"]] = shard_eps.get(it["seal_port"], 0) + eps
    for port, eps in shard_eps.items():
        if eps > SHARD_EPS_WARN:
            warns.append(f"SignaP :{port} toplam {eps} EPS alıyor; intake'leri başka bir porta dağıtın")
    if errors:
        print("HATA:\n  " + "\n  ".join(errors))
        sys.exit(1)

    os.makedirs(out, exist_ok=True)
    tpl = open(os.path.join(HERE, "logstash", "intake.conf.tpl")).read()
    seal_tpl = open(os.path.join(HERE, "logstash", "live-seal.conf")).read()
    es_tpl = open(os.path.join(HERE, "logstash", "live-es.conf")).read()
    seq_rb = open(os.path.join(HERE, "logstash", "seq.rb")).read()
    targets = []
    tls = bool(topo.get("signap_tls", False))
    scheme = "https" if tls else "http"
    per_part = bool(topo.get("seal_per_partition", False))
    intake_q = topo.get("intake_queue", "persisted")
    es_workers = int(topo.get("live_es_workers", 8))
    # true: her intake'in kendi ES pipeline'ı (ve disk kuyruğu) olur; intake'ler tek kuyrukta sıra beklemez
    es_per_intake = bool(topo.get("live_es_per_intake", False))
    # Kuyruğun kaç olayda bir diske zorla yazılacağı (fsync). Logstash varsayılanı 1024. Süreç çökmesinde kayıp
    # olmaz; makinenin elektriği kesilirse pipeline başına en fazla bu kadar son olay kaybolabilir.
    ckpt = int(topo.get("queue_checkpoint_events", 1024))

    queue_dir = topo.get("queue_dir", "/data/logstash-queue")
    qgb = {"intake": 10, "seal": 8 if per_part else 40, "es": 20 if es_per_intake else 60, **topo.get("queue_gb", {})}

    def queue_lines(kind, name, max_bytes):
        if kind == "memory":
            return "  queue.type: memory\n"
        return f"  queue.type: persisted\n  queue.max_bytes: {max_bytes}\n  path.queue: {queue_dir}/{name}\n" + (
            "" if ckpt == 1024 else f"  queue.checkpoint.writes: {ckpt}\n  queue.checkpoint.acks: {ckpt}\n")

    for node, nd in topo["logstash_nodes"].items():
        d = os.path.join(out, node)
        os.makedirs(d, exist_ok=True)
        pipes = []
        seal_addrs = []   # (pipeline id, address, seal port)
        for it in nd["intakes"]:
            es_addr = f"signap_live_es_{it['name']}" if es_per_intake else "signap_live_es"
            devices = " ".join(f'"{k}" => {int(v)}' for k, v in it["devices"].items())
            parts_list = sorted({int(v) for v in it["devices"].values()})
            sp = it["seal_port"]
            if per_part:
                # one ordered seal pipeline per partition: order is kept inside a partition,
                # partitions are sent to SignaP in parallel
                outs = [f'pipeline {{ send_to => ["{es_addr}"] }}']
                for i, p_ in enumerate(parts_list):
                    addr = f"signap_seal_{sp}_{it['name']}_p{p_}"
                    seal_addrs.append((f"seal-{sp}-{it['name']}-p{p_}", addr, sp))
                    kw = "if" if i == 0 else "else if"
                    outs.append(f'{kw} [integrity][partition] == {p_} {{ pipeline {{ send_to => ["{addr}"] }} }}')
                output_block = "output {\n  " + "\n  ".join(outs) + "\n}"
            else:
                addr = f"signap_seal_{sp}"
                if (f"seal-{sp}", addr, sp) not in seal_addrs:
                    seal_addrs.append((f"seal-{sp}", addr, sp))
                output_block = f'output {{ pipeline {{ send_to => ["{es_addr}", "{addr}"] }} }}'
            conf = (tpl.replace("__NAME__", it["name"]).replace("__PORT__", str(it["port"]))
                    .replace("__STREAM__", it["stream"]).replace("__DEVICES__", devices)
                    .replace("__UDP__\n", f'  udp {{ port => {it["port"]} codec => plain {{ charset => "UTF-8" }} receive_buffer_bytes => 33554432 workers => 1 }}\n'
                             if it.get("udp") else "")
                    .replace("'__REGEX__'", ls_string(FORMATS[it["format"]]))
                    .replace('output { pipeline { send_to => ["signap_live_es", "signap_live_seal"] } }', output_block))
            open(os.path.join(d, f"intake-{it['name']}.conf"), "w").write(conf)
            pipes.append(f"""- pipeline.id: intake-{it['name']}
  path.config: "/etc/logstash/signap-live/intake-{it['name']}.conf"
  pipeline.ecs_compatibility: disabled
  pipeline.workers: 1
  pipeline.ordered: true
  pipeline.batch.size: 1000
""" + queue_lines(intake_q, f"intake-{it['name']}", f"{qgb['intake']}gb"))
            if it.get("generator"):
                targets.append({"name": it["name"], "kind": it["generator"], "host": nd["host"], "port": it["port"],
                                "devices": list(it["devices"]), "eps": int(it.get("eps", 1000)),
                                "stream": it["stream"], "partitions": parts_list, "seal_port": sp})
        for pid, addr, sp in seal_addrs:
            conf = (seal_tpl.replace('address => "signap_live_seal"', f'address => "{addr}"')
                    .replace("__SIGNAP_URL__", f"{scheme}://{topo['signap_host']}:{sp}/api/ingest/logstash")
                    .replace("__TLS_OPTS__\n", TLS_OPTS if tls else ""))
            open(os.path.join(d, f"{pid}.conf"), "w").write(conf)
            pipes.append(f"""- pipeline.id: {pid}
  path.config: "/etc/logstash/signap-live/{pid}.conf"
  pipeline.ecs_compatibility: disabled
  pipeline.workers: 1
  pipeline.ordered: true
  pipeline.batch.size: 2000
""" + queue_lines("persisted", pid, f"{qgb['seal']}gb"))
        es = (es_tpl.replace("__ES_USER__", topo.get("es_user", "logstash_internal"))
              .replace("__ES_CA__", topo.get("es_ca_path", "/etc/logstash/certs/ca.crt"))
              .replace("__ES_GZIP__", str(int(topo.get("es_gzip", 0))))).replace("__ES_HOSTS__", json.dumps(topo["es_hosts"]))
        es_pipes = ([(f"live-es-{it['name']}", f"signap_live_es_{it['name']}") for it in nd["intakes"]]
                    if es_per_intake else [("live-es", "signap_live_es")])
        for pid, addr in es_pipes:
            open(os.path.join(d, f"{pid}.conf"), "w").write(
                es.replace('address => "signap_live_es"', f'address => "{addr}"'))
            pipes.append(f"""- pipeline.id: {pid}
  path.config: "/etc/logstash/signap-live/{pid}.conf"
  pipeline.ecs_compatibility: disabled
  pipeline.workers: {es_workers}
  pipeline.batch.size: 2000
""" + queue_lines("persisted", pid, f"{qgb['es']}gb"))
        if nd.get("ls_heap") or topo.get("ls_heap"):
            open(os.path.join(d, "HEAP"), "w").write(str(nd.get("ls_heap") or topo.get("ls_heap")) + "\n")
        open(os.path.join(d, "pipelines.yml"), "w").write(
            f"# {node} ({nd['host']}) - gen_live_config.py ile üretildi\n" + "\n".join(pipes))
        open(os.path.join(d, "seq.rb"), "w").write(seq_rb)
        open(os.path.join(d, "HOST"), "w").write(nd["host"] + "\n")

    json.dump(targets, open(os.path.join(out, "rally-targets.json"), "w"), indent=1)
    open(os.path.join(out, "seal-urls.txt"), "w").write("".join(
        f"{scheme}://{topo['signap_host']}:{p}/api/ingest/logstash\n" for p in sorted(shard_eps)))
    open(os.path.join(out, "SIGNAP_HOST"), "w").write(topo["signap_host"] + "\n")
    open(os.path.join(out, "es-hosts.txt"), "w").write("\n".join(topo["es_hosts"]) + "\n")
    lines = [f"Topoloji: {topo.get('description', '')}", f"Toplam planlanan EPS: {total:,}", "",
             "SignaP'ta (Veri Entegrasyonu > Yeni Entegrasyon, tür Logstash) açılacak portlar,",
             "her biri ayrı bir mühürleme süreci (token'ı SignaP üretir), "
             + ("TLS (HTTPS) AÇIK:" if tls else "TLS KAPALI (şifresiz HTTP):")]
    for port in sorted(shard_eps):
        lines.append(f"  :{port}  ~{shard_eps[port]:,} EPS")
    lines += ["", "Logstash node'ları:"]
    for node, nd in topo["logstash_nodes"].items():
        eps = sum(int(i.get("eps", 0)) for i in nd["intakes"])
        lines.append(f"  {node} {nd['host']}: " + ", ".join(f"{i['name']}:{i['port']}" for i in nd["intakes"]) + f"  (~{eps:,} EPS)")
    lines += ["", "Uyarılar:"] + [f"  - {w}" for w in warns] if warns else ["", "Uyarı yok."]
    open(os.path.join(out, "PLAN.txt"), "w").write("\n".join(lines) + "\n")
    print("\n".join(lines))


if __name__ == "__main__":
    if len(sys.argv) != 3:
        print(__doc__)
        sys.exit(2)
    main(sys.argv[1], sys.argv[2])
