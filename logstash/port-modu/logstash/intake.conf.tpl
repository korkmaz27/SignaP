# __NAME__: tcp __PORT__ -> sıra numarası -> (ES, SignaP)
input {
  tcp { port => __PORT__ codec => line { charset => "UTF-8" } }
__UDP__
}
filter {
  mutate { rename => { "host" => "[signap][sender_ip]" } remove_field => [ "port", "@version" ] }
  ruby {
    path => "/etc/logstash/signap-live/seq.rb"
    script_params => {
      "stream" => "__STREAM__"
      "device_regex" => '__REGEX__'
      "devices" => { __DEVICES__ }
    }
  }
}
output { pipeline { send_to => ["signap_live_es", "signap_live_seal"] } }
