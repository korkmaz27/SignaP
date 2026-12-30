# Muhurlenecek metni hazirlar -> [integrity][original]. Yalnizca listedeki kaynaklar icin; diger loglara dokunmaz.
#   metin satiri olan kaynaklar (syslog, IIS, nginx, auditd, Exchange...): agent'in okudugu satir (message), aynen
#   Windows olaylari ve satiri olmayanlar: agent'tan gelen olayin alanlari, JSON metni olarak (agent bilgisi ve okunur mesaj haric)
def register(params)
  @ds = params["datasets"].to_a
  @atla = params["skip"].to_h.map { |k, v| [k, Regexp.new(v)] }.to_h     # entegrasyonun ES'te attigi satirlar
end

def duz(v)
  case v
  when Hash then v.keys.map(&:to_s).sort.to_h { |k| [k, duz(v.key?(k) ? v[k] : v[k.to_sym])] }
  when Array then v.map { |x| duz(x) }
  when String, Integer, Float, true, false, nil then v
  else v.to_s
  end
end

def filter(event)
  ds = event.get("[data_stream][dataset]").to_s
  return [event] unless event.get("[data_stream][type]") == "logs" && @ds.include?(ds)
  o = event.get("[event][original]")          # agent ham metni zaten gonderiyorsa (preserve_original_event) o muhurlenir
  if o.is_a?(String) && !o.empty?
    event.set("[integrity][original]", o)
    return [event]
  end
  m = event.get("message")
  if event.get("winlog").nil? && m.is_a?(String) && !m.empty?
    return [event] if @atla[ds] && m =~ @atla[ds]
    event.set("[integrity][original]", m)
  else
    h = event.to_hash.reject { |k, _| %w[agent elastic_agent ecs data_stream input tags @version integrity message].include?(k.to_s) }
    h["message"] = m if m.is_a?(String) && (h["winlog"].nil? || (h["winlog"].is_a?(Hash) && h["winlog"]["event_data"].nil?))
    event.set("[integrity][original]", LogStash::Json.dump(duz(h)))
  end
  [event]
end
