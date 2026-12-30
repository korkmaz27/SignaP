# OTOMATIK MUHUR: agent'tan gelen BUTUN loglar muhurlenir; yeni eklenen kaynak icin ayar gerekmez.
#   haric    : muhurlenmeyen turler (sonunda * olabilir), or. agent'in kendi calisma kayitlari
#   kopya    : entegrasyonu ES'te kayit atan ya da _id degistiren turler (dosyadan). Asil kayit eskisi gibi yazilir,
#              ham metni ayrica <tur>_ham akisina yazilip ORADA muhurlenir (yoksa atilan kayit "bozulma" gorunur)
#   dogrudan : kopya listesinde olsa bile dogrudan muhurlenen, denenmis turler
#   skip     : {"tur ya da on eki" => "regex"}: entegrasyonun ES'te attigi satirlar; muhurlenmez, o turun kalani dogrudan muhurlenir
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
  h = params["haric"].to_a
  @haric = h.reject { |x| x.end_with?("*") }
  @on_ek = h.select { |x| x.end_with?("*") }.map { |x| x.chomp("*") }
  @kopya = File.readlines(params.fetch("kopya_dosyasi")).map(&:strip).reject(&:empty?).to_h { |x| [x, true] }
  raise "SignaP: kopya listesi bos" if @kopya.empty?
  params["dogrudan"].to_a.each { |x| @kopya.delete(x) }
  @atla = params["skip"].to_h.map { |k, v| [k, Regexp.new(v)] }
  @message_yeter = params["message_yeter"].to_s == "true"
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

# muhurlenecek metin; nil = muhurlenmez
def metin(event, ds)
  o = event.get("[event][original]")          # agent ham metni zaten gonderiyorsa (preserve_original_event) o muhurlenir
  return o if o.is_a?(String) && !o.empty?
  m = event.get("message")
  if (event.get("winlog") ? @message_yeter : !alanli?(event)) && m.is_a?(String) && !m.empty?
    return nil if (rx = atla(ds)) && m =~ rx
    return m
  end
  h = event.to_hash.reject { |k, _| %w[agent elastic_agent ecs data_stream input tags @version integrity message].include?(k.to_s) }
  h["message"] = m if m.is_a?(String) && (h["winlog"].nil? || (h["winlog"].is_a?(Hash) && h["winlog"]["event_data"].nil?))
  LogStash::Json.dump(duz(h))
end

def filter(event)
  ds = event.get("[data_stream][dataset]").to_s
  return [event] if event.get("[data_stream][type]") != "logs" || ds.empty? || @haric.include?(ds) || @on_ek.any? { |x| ds.start_with?(x) }
  t = metin(event, ds)
  return [event] if t.nil?
  if !@kopya[ds] || atla(ds)
    event.set("[integrity][original]", t)
    return [event]
  end
  k = LogStash::Event.new("@timestamp" => event.get("@timestamp"), "message" => t, "integrity" => { "original" => t },
                          "data_stream" => { "type" => "logs", "dataset" => ds + "_ham", "namespace" => event.get("[data_stream][namespace]") })
  ad = event.get("[host][name]") || event.get("[agent][name]")
  k.set("[host][name]", ad) if ad.is_a?(String)
  [event, k]
end
