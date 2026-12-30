"""
Hat (lane) düzeni: syslog-ng -> Logstash (JSON satırı) -> ES + SignaP. gen_live_config.py, topolojide "lanes" varsa bunu kullanır.

  intake-giris   : kaynak başına bir TCP portu; satırı olduğu gibi alır, sırayla hatlara dağıtır (çok işçili)
  intake-hatN    : tek işçi; hatta sıra numarası verir   partition = node_sırası * lanes + N
  live-es-hatN   : JSON'u açar, alanları kurumun mevcut main.conf'uyla aynı adlara çevirir, ES'e yazar (disk kuyruğu)
  seal-PORT-hatN : ham satırı SignaP'a mühürlemeye gönderir (disk kuyruğu)
Mühürlenen metin (event.original) syslog-ng'nin gönderdiği satırın tamamıdır: mesaj, cihaz adı, zaman ve kaynak IP.
"""
import json
import os

TLS = ('    ssl_certificate_authorities => ["/etc/logstash/certs/signap-listener.crt"]\n'
       '    ssl_verification_mode => "full"\n')

LIVE_ES = '''input { pipeline { address => "signap_es_hat__N__" } }
filter {
  json { source => "[event][original]" target => "[syslogng]" }
  if "_jsonparsefailure" in [tags] {
    mutate { copy => { "[event][original]" => "message" } }
  } else {
    date { match => ["[syslogng][ISODATE]", "ISO8601"] remove_field => ["[syslogng][ISODATE]"] }
    mutate {
      rename => {
        "[syslogng][MESSAGE]"  => "message"
        "[syslogng][HOST]"     => "[host][name]"
        "[syslogng][PROGRAM]"  => "[process][name]"
        "[syslogng][PID]"      => "[process][pid]"
        "[syslogng][SOURCEIP]" => "[source][ip]"
        "[syslogng][FACILITY]" => "[log][syslog][facility][name]"
        "[syslogng][PRIORITY]" => "[log][syslog][severity][name]"
      }
    }
  }
  ruby {
    code => '
      ds = event.get("[integrity][source]").to_s.sub(/:\\d+\\z/, "")
      t, d, n = ds.split("-", 3)
      event.set("[@metadata][ds]", ds)
      event.set("[data_stream][type]", t); event.set("[data_stream][dataset]", d); event.set("[data_stream][namespace]", n)
    '
  }
}
output {
  elasticsearch {
    hosts => __HOSTS__
    user => "__USER__"
    password => "__PW__"
    ssl_enabled => true
    ssl_certificate_authorities => ["__CA__"]
    data_stream => "false"
    index => "%{[@metadata][ds]}"
    action => "create"
    manage_template => false
    ilm_enabled => false
    compression_level => __GZIP__
    document_id => "%{[integrity][source]}:%{[integrity][seq]}"
  }
}
'''


def generate(topo, out, here):
    lanes, sources = int(topo["lanes"]), topo["sources"]
    seal_ports = topo["seal_ports"]
    assert len({s["port"] for s in sources}) == len(sources), "kaynak portları farklı olmalı"
    assert len({s["stream"] for s in sources}) == len(sources), "her kaynağın akış adı farklı olmalı"
    for s in sources:
        assert s["stream"].startswith("logs-signap.") and s["stream"].count("-") == 2, f"akış adı logs-signap.<ad>-<ortam> olmalı: {s['stream']}"
    seal_tpl = open(os.path.join(here, "logstash", "live-seal.conf")).read()
    seq_rb = open(os.path.join(here, "logstash", "seq_lane.rb")).read()
    qdir = topo.get("queue_dir", "/data/logstash-queue")
    q = {"es": 40, "seal": 15, **topo.get("queue_gb", {})}
    ckpt = int(topo.get("queue_checkpoint_events", 1024))
    scheme = "https" if topo.get("signap_tls") else "http"
    pw = "${%s}" % topo["es_password_var"] if topo.get("es_password_var") else "__LS_PW__"
    total = sum(int(s.get("eps", 0)) for s in sources)
    nodes = list(topo["logstash_nodes"].items())
    targets = []

    def pipe(pid, workers, batch, queue=None, ordered=False):
        s = (f'- pipeline.id: {pid}\n  path.config: "/etc/logstash/signap-live/{pid}.conf"\n'
             f"  pipeline.ecs_compatibility: disabled\n  pipeline.workers: {workers}\n  pipeline.batch.size: {batch}\n")
        if ordered:
            s += "  pipeline.ordered: true\n"
        if not queue:
            return s + "  queue.type: memory\n"
        return s + (f"  queue.type: persisted\n  queue.max_bytes: {queue}gb\n  path.queue: {qdir}/{pid}\n"
                    f"  queue.checkpoint.writes: {ckpt}\n  queue.checkpoint.acks: {ckpt}\n")

    for ni, (node, nd) in enumerate(nodes):
        d = os.path.join(out, node)
        os.makedirs(d, exist_ok=True)

        def w(name, text):
            with open(os.path.join(d, name), "w") as f:
                f.write(text)

        inputs = "\n".join(
            f'  tcp {{ port => {s["port"]} codec => line {{ charset => "UTF-8" }} add_field => {{ "[signap][stream]" => "{s["stream"]}" }} }}'
            for s in sources)
        route = "\n".join(f'  {"if" if n == 0 else "else if"} [@metadata][hat] == {n} {{ pipeline {{ send_to => ["signap_hat{n}"] }} }}'
                          for n in range(lanes))
        w("intake-giris.conf", f"""# Kaynak başına bir port. Satır değiştirilmeden alınır.
input {{
{inputs}
}}
filter {{
  mutate {{ remove_field => [ "host", "port", "@version" ] }}
  ruby {{ init => "@c = 0" code => 'event.set("[@metadata][hat]", ((@c += 1) / 100) % {lanes})' }}
}}
output {{
{route}
}}
""")
        pipes = [pipe("intake-giris", int(topo.get("giris_workers", 4)), 1000)]
        for n in range(lanes):
            part, port = ni * lanes + n, seal_ports[n % len(seal_ports)]
            sid = f"seal-{port}-hat{n}"
            w(f"intake-hat{n}.conf", f"""input {{ pipeline {{ address => "signap_hat{n}" }} }}
filter {{ ruby {{ path => "/etc/logstash/signap-live/seq.rb" script_params => {{ "partition" => {part} }} }} }}
output {{ pipeline {{ send_to => ["signap_es_hat{n}", "signap_seal_hat{n}"] }} }}
""")
            w(f"live-es-hat{n}.conf", LIVE_ES.replace("__N__", str(n)).replace("__HOSTS__", json.dumps(topo["es_hosts"]))
              .replace("__USER__", topo["es_user"]).replace("__PW__", pw).replace("__CA__", topo["es_ca_path"])
              .replace("__GZIP__", str(int(topo.get("es_gzip", 1)))))
            w(f"{sid}.conf", seal_tpl.replace('address => "signap_live_seal"', f'address => "signap_seal_hat{n}"')
              .replace("__SIGNAP_URL__", f"{scheme}://{topo['signap_host']}:{port}/api/ingest/logstash")
              .replace("__TLS_OPTS__\n", TLS if scheme == "https" else ""))
            pipes += [pipe(f"intake-hat{n}", 1, 1000, ordered=True),
                      pipe(f"live-es-hat{n}", int(topo.get("live_es_workers", 3)), 2000, q["es"]),
                      pipe(sid, 1, 2000, q["seal"], ordered=True)]
        w("pipelines.yml", f"# {node} ({nd['host']}) - gen_lanes.py ile üretildi\n" + "\n".join(pipes))
        w("seq.rb", seq_rb)
        w("HOST", nd["host"] + "\n")
        w("PARTS.json", json.dumps([[s["stream"], ni * lanes + n] for s in sources for n in range(lanes)]))
        if topo.get("ls_heap"):
            w("HEAP", topo["ls_heap"] + "\n")
        for s in sources:
            if s.get("generator"):
                targets.append({"name": f"{s['name']}-{ni + 1}", "kind": s["generator"], "host": nd["host"], "port": s["port"],
                                "devices": s["devices"], "eps": int(s["eps"]) // len(nodes), "stream": s["stream"],
                                "partitions": [ni * lanes + n for n in range(lanes)], "seal_port": seal_ports[0]})

    def put(name, text):
        with open(os.path.join(out, name), "w") as f:
            f.write(text)

    used = sorted({seal_ports[n % len(seal_ports)] for n in range(lanes)})
    put("rally-targets.json", json.dumps(targets, indent=1))
    put("seal-urls.txt", "".join(f"{scheme}://{topo['signap_host']}:{p}/api/ingest/logstash\n" for p in used))
    put("SIGNAP_HOST", topo["signap_host"] + "\n")
    put("es-hosts.txt", "\n".join(topo["es_hosts"]) + "\n")
    per_node, down = total // len(nodes), total // max(1, len(nodes) - 1)
    plan = [f"Topoloji: {topo.get('description', '')}", f"Toplam planlanan EPS: {total:,}", "",
            f"Logstash node başına ~{per_node:,} EPS (bir node durursa ~{down:,}), hat başına ~{per_node // lanes:,}",
            f"SignaP portu başına ~{total // len(used):,} EPS: {', '.join(map(str, used))}",
            f"Partition sayısı: kaynak başına {len(nodes) * lanes}",
            f"Disk kuyruğu: node başına en çok {lanes * (q['es'] + q['seal'])} GB", "", "Kaynak -> port -> akış:"]
    plan += [f"  {s['name']}: tcp/{s['port']} -> {s['stream']}" for s in sources]
    plan += ["", "Logstash node'ları:"] + [f"  {n} {nd['host']}" for n, nd in nodes]
    put("PLAN.txt", "\n".join(plan) + "\n")
    print("\n".join(plan))
