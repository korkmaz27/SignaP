# SignaP sıra numarası atayıcı (Logstash ruby filter, script dosyası).
# Kaynak (data stream) + cihaz -> partition eşlemesi yapar ve her (kaynak, partition) için
# kesintisiz artan integrity.seq verir. Numara blokları diske ÖNCE yazılır, sonra kullanılır:
# Logstash çökerse en fazla bir blok kadar boşluk oluşur, aynı numara asla iki olaya verilmez.
# Bu filtre pipeline.workers: 1 ve pipeline.ordered: true olan bir pipeline'da çalışmalıdır.
require "zlib"
require "fileutils"

def register(params)
  @stream     = params.fetch("stream")                     # örn. logs-signap.panos-default
  @regex      = Regexp.new(params.fetch("device_regex"))   # 1. grup = cihaz adı
  @devices    = params.fetch("devices", {})                # cihaz -> partition (sabit eşleme)
  # Eşlemede olmayan cihazlar yalnızca BU intake'in partition'larına dağıtılır: başka bir node'un
  # partition'ına düşerse aynı sıra numarası iki kez verilir ve ES ikinci olayı reddeder (log kaybı).
  @own        = @devices.values.map(&:to_i).uniq.sort
  @own        = [0] if @own.empty?
  @dir        = params.fetch("state_dir", "/var/lib/logstash/signap-seq")
  @block      = params.fetch("block", 10000).to_i
  FileUtils.mkdir_p(@dir)
  @next = {}
  @limit = {}
end

def partition_for(device)
  return @devices[device].to_i if @devices.key?(device)
  @own[Zlib.crc32(device.to_s) % @own.size]
end

def reserve(key)
  path = File.join(@dir, key)
  unless @next.key?(key)
    @next[key] = File.exist?(path) ? File.read(path).strip.to_i : 0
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
  original = event.get("message").to_s
  m = @regex.match(original)
  device = m ? m[1] : "unknown"
  part = partition_for(device)
  event.set("[event][original]", original)
  event.remove("message")   # aynı metin kuyruklarda iki kez taşınmasın; ES'e yazmadan önce live-es geri koyar
  event.set("[integrity][source]", "#{@stream}:#{part}")
  event.set("[integrity][partition]", part)
  event.set("[integrity][seq]", reserve("#{@stream}_#{part}"))
  event.set("[observer][name]", device)
  event.set("[signap][unlisted_device]", true) unless @devices.key?(device)   # Kibana'da: signap.unlisted_device: true
  [event]
end
