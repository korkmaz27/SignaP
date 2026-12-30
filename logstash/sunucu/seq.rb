# SignaP sira numarasi (normal sunucu). Bolum numarasi kurulumda verilir ve butun Logstash sunucularinda FARKLI olmalidir.
# Sayac diskte; numara bloklari diske ONCE yazilir, sonra kullanilir. Dosya silinirse saat degerinden (ms) baslar: numara geri gitmez.
# EMNIYET VALFI: SignaP uzun sure kapali kalip muhur kuyrugu dolmaya yaklasirsa loglar DURMAZ, muhursuz olarak ES'e akar
# (etiket: signap_muhursuz); kuyruk bosalinca muhurleme kendiliginden surer. pipeline.workers: 1 ve pipeline.ordered: true gerekir.
require "fileutils"

def register(params)
  @part = Integer(params.fetch("bolum"))
  @dir   = params.fetch("state_dir", "/var/lib/logstash/signap-seq")
  @block = params.fetch("block", 10000).to_i
  @kuyruk = params.fetch("queue_dir")
  @ust = params.fetch("queue_max_bytes").to_f * 0.85
  @alt = params.fetch("queue_max_bytes").to_f * 0.60
  @aralik = params.fetch("check_seconds", 5).to_f
  @bak = 0.0
  @acik = false
  FileUtils.mkdir_p(@dir)
  @next = {}
  @limit = {}
end

def valf_acik?
  t = Process.clock_gettime(Process::CLOCK_MONOTONIC)
  return @acik if t - @bak < @aralik && @bak > 0
  @bak = t
  dolu = Dir.glob(File.join(@kuyruk, "page.*")).sum { |f| File.size(f) rescue 0 }
  yeni = @acik ? dolu > @alt : dolu > @ust
  if yeni != @acik && respond_to?(:logger)
    yeni ? logger.warn("SignaP: muhur kuyrugu dolmak uzere, loglar gecici olarak MUHURSUZ yaziliyor") : logger.warn("SignaP: muhur kuyrugu bosaldi, muhurleme yeniden basladi")
  end
  @acik = yeni
end

def reserve(key)
  path = File.join(@dir, key)
  unless @next.key?(key)
    saved = File.exist?(path) ? File.read(path).strip : ""
    @next[key] = saved =~ /\A\d+\z/ ? saved.to_i : Time.now.to_i * 1000
    @limit[key] = @next[key]
  end
  if @next[key] >= @limit[key]
    @limit[key] = @next[key] + @block
    tmp = path + ".tmp"
    File.open(tmp, "w") { |f| f.write(@limit[key].to_s); f.flush; f.fsync }
    File.rename(tmp, path)
  end
  seq = @next[key]
  @next[key] += 1
  seq
end

def filter(event)
  return [event] if event.get("[integrity][original]").nil?       # muhurlenmeyen tur
  if valf_acik?
    return [] if event.get("[@metadata][signap_ham]")             # ham kopya: asli zaten yazildi
    event.remove("integrity")
    event.tag("signap_muhursuz")
    return [event]
  end
  ds = %w[type dataset namespace].map { |k| event.get("[data_stream][#{k}]").to_s }.join("-")
  event.set("[integrity][source]", "#{ds}:#{@part}")
  event.set("[integrity][partition]", @part)
  event.set("[integrity][seq]", reserve("#{ds}_#{@part}"))
  [event]
end
