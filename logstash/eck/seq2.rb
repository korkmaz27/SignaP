# SignaP sira numarasi (Kubernetes/ECK). Bolum = pod numarasi (logstash-ls-0 -> 0), boylece podlar ayni numarayi kullanamaz.
# Sayac kalici diskte; numara bloklari diske ONCE yazilir, sonra kullanilir. Disk silinirse saat degerinden (ms) baslar:
# numara asla geri gitmez, yeni loglar "tekrar" sayilip atilmaz. pipeline.workers: 1 ve pipeline.ordered: true gerekir.
# EMNIYET VALFI: SignaP uzun sure kapali kalip muhur kuyrugu dolmaya yaklasirsa (ust) loglar DURMAZ, muhursuz olarak ES'e
# akmaya devam eder (etiket: signap_muhursuz); kuyruk bosalinca (alt) muhurleme kendiliginden surer.
require "fileutils"

def register(params)
  pod = params["pod"] || ENV["HOSTNAME"].to_s
  @part = pod[/-(\d+)\z/, 1]&.to_i
  raise "SignaP: pod numarasi bulunamadi: #{pod}" unless @part
  @part += params["serit"].to_i      # ikinci serit AYRI bolum kullanir (10, 11...): iki serit ayni numarayi asla veremez
  @dir   = params.fetch("state_dir", "/usr/share/logstash/data/signap-seq")
  @block = params.fetch("block", 10000).to_i
  @kuyruk = params.fetch("queue_dir", "/usr/share/logstash/data/queue/signap-seal")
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
  if valf_acik?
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
