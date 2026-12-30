# SignaP sıra numarası atayıcı (hat düzeni). Her hat (lane) kendi partition numarasını kullanır; cihazdan bağımsızdır,
# bu yüzden tek bir çok yoğun kaynak birden fazla hatta bölünebilir. Numara blokları diske ÖNCE yazılır, sonra kullanılır.
# pipeline.workers: 1 ve pipeline.ordered: true olan pipeline'da çalışmalıdır.
require "fileutils"

def register(params)
  @part  = params.fetch("partition").to_i
  @dir   = params.fetch("state_dir", "/var/lib/logstash/signap-seq")
  @block = params.fetch("block", 10000).to_i
  FileUtils.mkdir_p(@dir)
  @next = {}
  @limit = {}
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
  stream = event.remove("[signap][stream]")
  event.set("[event][original]", event.remove("message").to_s)
  event.set("[integrity][source]", "#{stream}:#{@part}")
  event.set("[integrity][partition]", @part)
  event.set("[integrity][seq]", reserve("#{stream}_#{@part}"))
  [event]
end
