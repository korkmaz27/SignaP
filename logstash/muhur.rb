# OTOMATIK MUHUR: agent'tan gelen BUTUN loglar muhurlenir; yeni eklenen kaynak icin ayar gerekmez.
#   haric    : muhurlenmeyen turler (sonunda * olabilir), or. agent'in kendi calisma kayitlari
#   kopya    : entegrasyonu ES'te kayit atan ya da _id degistiren turler (dosyadan). Asil kayit eskisi gibi yazilir,
#              ham metni ayrica <tur>_ham akisina yazilip ORADA muhurlenir (yoksa atilan kayit "bozulma" gorunur)
#   dogrudan : kopya listesinde olsa bile dogrudan muhurlenen, denenmis turler
#   skip     : {"tur ya da on eki" => "regex"}: entegrasyonun ES'te attigi satirlar; muhurlenmez, o turun kalani dogrudan muhurlenir
#   mod      : bos = tek adim (agent hatti). "yakala" = metni hattin BASINDA sakla. "karar" = hattin sonunda, kesinlesmis ture gore karar ver
#   message_yeter : true ise Windows olaylarinda da message muhurlenir (varsayilan: olayin alanlari, JSON metni)
# message'in ham satirin kendisi oldugu girdiler. Digerlerinde (Elastic Defend, auditd ...) bilgi alanlardadir, message yalnizca
# "Endpoint file event" gibi bir basliktir; onu muhurlemek icerigi korumaz -> butun alanlar JSON olarak muhurlenir.
HAM_GIRDI = %w[log filestream logfile container docker journald stdin tcp udp unix syslog httpjson cel http_endpoint aws-s3 aws-cloudwatch
               azure-eventhub azure-blob-storage gcs gcp-pubsub kafka mqtt redis o365audit salesforce streaming websocket benchmark].to_h { |x| [x, true] }
ORTAK = %w[@timestamp @version message agent elastic_agent ecs data_stream input tags host event log cloud container orchestrator
           kubernetes fields labels integrity].to_h { |x| [x, true] }

def alanli?(event)
  !HAM_GIRDI[event.get("[input][type]").to_s] && event.to_hash.keys.any? { |k| !ORTAK[k.to_s] }
end

def register(params)
  @mod = params["mod"].to_s
  @message_yeter = params["message_yeter"].to_s == "true"
  return if @mod == "yakala"
  @hedef = params["hedefler"].to_h            # karar: "h1" => ["dogrudan", tip, tur, namespace, "true"/"false" (olaydaki alanlar kullanilsin mi)] ya da ["kopya", ad]
  h = params["haric"].to_a
  @haric = h.reject { |x| x.end_with?("*") }
  @on_ek = h.select { |x| x.end_with?("*") }.map { |x| x.chomp("*") }
  @kopya = File.readlines(params.fetch("kopya_dosyasi")).map(&:strip).reject(&:empty?).to_h { |x| [x, true] }
  raise "SignaP: kopya listesi bos" if @kopya.empty?
  params["dogrudan"].to_a.each { |x| @kopya.delete(x) }
  @atla = params["skip"].to_h.map { |k, v| [k, Regexp.new(v)] }
end

def atla(ds)
  @atla.each { |k, rx| return rx if ds.start_with?(k) }
  nil
end

def duz(v)
  case v
  when Hash then v.keys.map(&:to_s).sort.to_h { |k| [k, duz(v.key?(k) ? v[k] : v[k.to_sym])] }
  when Array then v.map { |x| duz(x) }
  when String, Integer, Float, true, false, nil then v
  else v.to_s
  end
end

def metin(event)
  o = event.get("[event][original]")          # agent ham metni zaten gonderiyorsa (preserve_original_event) o muhurlenir
  return o if o.is_a?(String) && !o.empty?
  m = event.get("message")
  if (event.get("winlog") ? @message_yeter : !alanli?(event)) && m.is_a?(String) && !m.empty?
    return m
  end
  h = event.to_hash.reject { |k, _| %w[agent elastic_agent ecs data_stream input tags @version integrity message].include?(k.to_s) }
  h["message"] = m if m.is_a?(String) && (h["winlog"].nil? || (h["winlog"].is_a?(Hash) && h["winlog"]["event_data"].nil?))
  LogStash::Json.dump(duz(h))
end

def haric?(ds)
  @haric.include?(ds) || @on_ek.any? { |x| ds.start_with?(x) }
end

def kopya(event, ds, ns, t)
  k = LogStash::Event.new("@timestamp" => event.get("@timestamp"), "message" => t, "integrity" => { "original" => t },
                          "data_stream" => { "type" => "logs", "dataset" => ds + "_ham", "namespace" => ns })
  ad = event.get("[host][name]") || event.get("[agent][name]")
  k.set("[host][name]", ad) if ad.is_a?(String)
  k
end

def filter(event)
  return yakala(event) if @mod == "yakala"
  return karar(event) if @mod == "karar"
  ds = event.get("[data_stream][dataset]").to_s
  return [event] if event.get("[data_stream][type]") != "logs" || ds.empty? || haric?(ds)
  muhurle(event, ds, metin(event))
end

def muhurle(event, ds, t)
  rx = atla(ds)
  return [event] if rx && t =~ rx
  if !@kopya[ds] || rx
    event.set("[integrity][original]", t)
    return [event]
  end
  [event, kopya(event, ds, event.get("[data_stream][namespace]"), t)]
end

# Musterinin filtreleri calismadan once: metin @metadata'da tasinir, ES'e yazilmaz
def yakala(event)
  tip = event.get("[data_stream][type]")
  event.set("[@metadata][signap_metin]", metin(event)) if (tip.nil? || tip == "logs") && event.get("[@metadata][signap_metin]").nil?
  [event]
end

def karar(event)
  no = event.get("[@metadata][signap_hedef]").to_s
  h = @hedef.fetch(no)
  t = event.get("[@metadata][signap_metin]")
  if t.nil?                                    # filtrelerin urettigi olay: son hali muhurlenir
    t = metin(event)
    event.tag("signap_gec_metin") if h[0] == "dogrudan"
  end
  if h[0] == "kopya"                           # asil kaydi musterinin kendi ciktisi yazdi; burada yalnizca ham kopya
    ad = event.sprintf(h[1]).downcase.gsub(/%\{[^}]*\}/, "").gsub(/[^a-z0-9_.]+/, "_").gsub(/\A[_.]+|[_.]+\z/, "")
    ad = "diger" if ad.empty?
    k = kopya(event, ad[0, 90], "default", t)
    k.set("[@metadata][signap_hedef]", no)
    k.set("[@metadata][signap_ham]", true)
    return [k]
  end
  %w[type dataset namespace].each_with_index do |a, i|
    alan = "[data_stream][#{a}]"
    event.set(alan, h[i + 1]) if h[4] != "true" || event.get(alan).to_s.empty?
  end
  ds = event.get("[data_stream][dataset]")
  return [event] if event.get("[data_stream][type]") != "logs" || haric?(ds)
  sonuc = muhurle(event, ds, t)
  sonuc[1].set("[@metadata][signap_hedef]", no) if sonuc[1]
  sonuc[1].set("[@metadata][signap_ham]", true) if sonuc[1]
  sonuc
end
