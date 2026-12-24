#!/bin/bash
# HTTP(S) rewrite (MITM) sidecar helper, shared by init.d and LuCI.
. /lib/functions.sh
. /usr/share/openclash/log.sh
. /usr/share/openclash/uci.sh
. /usr/share/openclash/openclash_curl.sh
. /usr/share/openclash/openclash_ps.sh

MITM_BIN="/etc/openclash/core/openclash_mitm"
MITM_DIR="/etc/openclash/mitm"
MITM_OVERRIDE_DIR="${MITM_DIR}/overrides"
MITM_WEATHERKIT="${MITM_DIR}/builtin_weatherkit.stoverride"
MITM_CA_CERT="${MITM_DIR}/ca.crt"
MITM_CA_KEY="${MITM_DIR}/ca.key"
MITM_CUSTOM="/etc/openclash/custom/openclash_custom_mitm.stoverride"
MITM_LOG="/tmp/openclash_mitm.log"
MITM_MANIFEST="/tmp/openclash_mitm.manifest"

mitm_enabled() {
   [ "$(uci_get_config "mitm_enable" || echo 0)" = "1" ]
}

weatherkit_enabled() {
   [ "$(uci_get_config "mitm_weatherkit_enable" || echo 0)" = "1" ]
}

yaml_quote() {
   local s="$1"
   s="${s//\\/\\\\}"
   s="${s//\"/\\\"}"
   s="${s//$'\r'/}"
   s="${s//$'\n'/}"
   printf '"%s"' "$s"
}

emit_yaml_str_list() {
   local indent="$1" key="$2" raw="$3" item
   local items=()
   raw="${raw//,/ }"
   for item in $raw; do
      [ -n "$item" ] && items+=("$item")
   done
   if [ ${#items[@]} -eq 0 ]; then
      printf '%s%s: "[]"\n' "$indent" "$key"
      return 0
   fi
   printf '%s%s:\n' "$indent" "$key"
   for item in "${items[@]}"; do
      printf '%s  - %s\n' "$indent" "$(yaml_quote "$item")"
   done
}

# Generate the built-in iRingo WeatherKit override from UCI settings.
generate_weatherkit_override() {
   if ! weatherkit_enabled; then
      rm -f "$MITM_WEATHERKIT" "${MITM_WEATHERKIT}.tmp"
      return 0
   fi

   local channel tag ver base_url
   channel=$(uci_get_config "mitm_wk_channel" || echo "v4")
   case "$channel" in
      v3)
         tag="v3.3.2"
         ver="3.3.2"
         ;;
      *)
         channel="v4"
         tag="v4.0.0-beta5"
         ver="4.0.0-beta5"
         ;;
   esac
   base_url="https://github.com/NSRingo/WeatherKit/releases/download/${tag}"

   local datasets weather_replace weather_provider alerts_provider nexthour_provider
   local pollutants_provider aq_index_replace aq_index_provider aq_algorithm
   local aq_force_primary aq_allow_overrange caiyun_token qweather_host qweather_token waqi_token
   local storage log_level block_asn_quic

   if datasets=$(uci_get_config "mitm_wk_datasets"); then
      :
   else
      datasets="airQuality currentWeather forecastDaily forecastHourly forecastNextHour weatherAlerts"
   fi
   weather_replace=$(uci_get_config "mitm_wk_weather_replace" || echo "CN")
   [ -z "$weather_replace" ] && weather_replace="CN"
   weather_provider=$(uci_get_config "mitm_wk_weather_provider" || echo "ColorfulClouds")
   [ -z "$weather_provider" ] && weather_provider="ColorfulClouds"
   alerts_provider=$(uci_get_config "mitm_wk_alerts_provider" || echo "QWeatherWeb")
   [ -z "$alerts_provider" ] && alerts_provider="QWeatherWeb"
   nexthour_provider=$(uci_get_config "mitm_wk_nexthour_provider" || echo "ColorfulClouds")
   [ -z "$nexthour_provider" ] && nexthour_provider="ColorfulClouds"
   pollutants_provider=$(uci_get_config "mitm_wk_pollutants_provider" || echo "ColorfulClouds")
   [ -z "$pollutants_provider" ] && pollutants_provider="ColorfulClouds"
   if aq_index_replace=$(uci_get_config "mitm_wk_aq_index_replace"); then
      :
   else
      aq_index_replace="HJ6332012"
   fi
   aq_index_provider=$(uci_get_config "mitm_wk_aq_index_provider" || echo "Calculate")
   [ -z "$aq_index_provider" ] && aq_index_provider="Calculate"
   aq_algorithm=$(uci_get_config "mitm_wk_aq_algorithm" || echo "EU_EAQI")
   [ -z "$aq_algorithm" ] && aq_algorithm="EU_EAQI"

   aq_force_primary=$(uci_get_config "mitm_wk_aq_force_primary" || echo "1")
   [ "$aq_force_primary" = "0" ] && aq_force_primary="false" || aq_force_primary="true"
   aq_allow_overrange=$(uci_get_config "mitm_wk_aq_allow_overrange" || echo "1")
   [ "$aq_allow_overrange" = "0" ] && aq_allow_overrange="false" || aq_allow_overrange="true"

   caiyun_token=$(uci_get_config "mitm_wk_caiyun_token" || true)
   qweather_host=$(uci_get_config "mitm_wk_qweather_host" || echo "devapi.qweather.com")
   [ -z "$qweather_host" ] && qweather_host="devapi.qweather.com"
   qweather_token=$(uci_get_config "mitm_wk_qweather_token" || true)
   waqi_token=$(uci_get_config "mitm_wk_waqi_token" || true)

   storage=$(uci_get_config "mitm_wk_storage" || echo "Argument")
   [ -z "$storage" ] && storage="Argument"
   log_level=$(uci_get_config "mitm_wk_log_level" || echo "WARN")
   [ -z "$log_level" ] && log_level="WARN"
   block_asn_quic=$(uci_get_config "mitm_wk_block_apple_asn_quic" || echo "0")

   _emit_wk_argument() {
      printf '      argument:\n'
      emit_yaml_str_list "        " "DataSets" "$datasets"
      printf '        Weather.Replace:\n'
      printf '          - %s\n' "$(yaml_quote "$weather_replace")"
      printf '        Weather.Provider: %s\n' "$(yaml_quote "$weather_provider")"
      printf '        WeatherAlerts.Provider: %s\n' "$(yaml_quote "$alerts_provider")"
      printf '        NextHour.Provider: %s\n' "$(yaml_quote "$nexthour_provider")"
      printf '        AirQuality.Current.Pollutants.Provider: %s\n' "$(yaml_quote "$pollutants_provider")"
      emit_yaml_str_list "        " "AirQuality.Current.Index.Replace" "$aq_index_replace"
      printf '        AirQuality.Current.Index.Provider: %s\n' "$(yaml_quote "$aq_index_provider")"
      printf '        AirQuality.Current.Index.ForceCNPrimaryPollutants: %s\n' "$aq_force_primary"
      printf '        AirQuality.Calculate.Algorithm: %s\n' "$(yaml_quote "$aq_algorithm")"
      printf '        AirQuality.Calculate.AllowOverRange: %s\n' "$aq_allow_overrange"
      printf '        API.QWeather.Host: %s\n' "$(yaml_quote "$qweather_host")"
      [ -n "$caiyun_token" ] && printf '        API.ColorfulClouds.Token: %s\n' "$(yaml_quote "$caiyun_token")"
      [ -n "$qweather_token" ] && printf '        API.QWeather.Token: %s\n' "$(yaml_quote "$qweather_token")"
      [ -n "$waqi_token" ] && printf '        API.WAQI.Token: %s\n' "$(yaml_quote "$waqi_token")"
      printf '        Storage: %s\n' "$(yaml_quote "$storage")"
      printf '        LogLevel: %s\n' "$(yaml_quote "$log_level")"
   }

   mkdir -p "$MITM_DIR"
   local tmp="${MITM_WEATHERKIT}.tmp"
   {
      cat <<EOF
# Auto-generated by OpenClash MITM built-in WeatherKit panel.
# Source: https://nsringo.github.io/guide/Weather/weather-kit.html
name: " iRingo: 🌤 WeatherKit (Built-in)"
desc: "Built-in iRingo WeatherKit ${ver} managed by OpenClash LuCI"
homepage: "https://NSRingo.github.io/guide/Weather/weather-kit"
version: "${ver}"

rules:
  - DOMAIN,weather-analytics-events.apple.com,REJECT-DROP
  - DOMAIN-SUFFIX,tthr.apple.com,REJECT-DROP
  - DOMAIN,tether.edge.apple,REJECT-DROP
EOF
      if [ "$block_asn_quic" = "1" ]; then
         if [ "$channel" = "v4" ]; then
            printf '  - AND,((OR,((IP-ASN,714,no-resolve),(IP-ASN,6185,no-resolve))),(PROTOCOL,QUIC),(NOT,((DOMAIN,mask-api.icloud.com)))),REJECT-DROP\n'
         else
            printf '  - AND,((OR,((IP-ASN,714,no-resolve),(IP-ASN,6185,no-resolve))),(PROTOCOL,QUIC)),REJECT-DROP\n'
         fi
      fi
      cat <<'EOF'

http:
  mitm:
    - "weatherkit.apple.com"
  script:
    - match: ^https?:\/\/weatherkit\.apple\.com\/api\/v1\/availability\/
      name: WeatherKit.api.v1.availability.response
      type: response
      require-body: true
EOF
      _emit_wk_argument
      cat <<'EOF'
    - match: ^https?:\/\/weatherkit\.apple\.com\/api\/v1\/airQualityScale\/
      name: WeatherKit.api.v1.airQualityScale.request
      type: request
EOF
      _emit_wk_argument
      cat <<'EOF'
    - match: ^https?:\/\/weatherkit\.apple\.com\/api\/v1\/weatherAlerts\?[^#]*&ids=[^&#]*-[0-9]{9}(?:&|$)
      name: WeatherKit.api.v1.weatherAlerts.request
      type: request
EOF
      _emit_wk_argument
      cat <<'EOF'
    - match: ^https?:\/\/weatherkit\.apple\.com\/api\/v1\/weatherAlerts\?[^#]*&ids=-?[0-9]+(?:\.[0-9]+)?,-?[0-9]+(?:\.[0-9]+)?(?:&|$)
      name: WeatherKit.api.v1.weatherAlerts.request
      type: request
EOF
      _emit_wk_argument
      cat <<'EOF'
    - match: ^https?:\/\/weatherkit\.apple\.com\/api\/v2\/weather\/
      name: WeatherKit.api.v2.weather.response
      type: response
      require-body: true
      binary-mode: true
EOF
      _emit_wk_argument
      if [ "$channel" = "v4" ]; then
         cat <<'EOF'
    - match: ^https?:\/\/weatherkit\.apple\.com\/api\/v3\/weather\/
      name: WeatherKit.api.v3.weather.response
      type: response
      require-body: true
      binary-mode: true
EOF
         _emit_wk_argument
      fi
      cat <<EOF

script-providers:
  WeatherKit.api.v1.availability.response:
    url: ${base_url}/response.bundle.js
    interval: 86400
  WeatherKit.api.v1.airQualityScale.request:
    url: ${base_url}/request.bundle.js
    interval: 86400
  WeatherKit.api.v1.weatherAlerts.request:
    url: ${base_url}/request.bundle.js
    interval: 86400
  WeatherKit.api.v2.weather.response:
    url: ${base_url}/response.bundle.js
    interval: 86400
EOF
      if [ "$channel" = "v4" ]; then
         cat <<EOF
  WeatherKit.api.v3.weather.response:
    url: ${base_url}/response.bundle.js
    interval: 86400
EOF
      fi
   } > "$tmp" && mv -f "$tmp" "$MITM_WEATHERKIT"
}

# Names are often non-ASCII, so a hash keeps sanitised file names unique.
mitm_override_file() {
   local safe hash
   safe=$(printf '%s' "$1" | tr -c 'A-Za-z0-9._-' '_' | cut -c1-48)
   hash=$(printf '%s' "$1" | md5sum | cut -c1-8)
   echo "${MITM_OVERRIDE_DIR}/${safe}_${hash}.stoverride"
}

section_override_file() {
   local section="$1" name="$2" path
   config_get path "$section" "path"
   case "$path" in
      "${MITM_OVERRIDE_DIR}/"*.stoverride)
         case "$path" in
            *..*|"${MITM_OVERRIDE_DIR}/"*/*|*$'\n'*|*$'\r'*) ;;
            *)
               printf '%s\n' "$path"
               return 0
               ;;
         esac
         ;;
   esac
   mitm_override_file "$name"
}

# A custom override that only holds comments must not count as an override.
mitm_custom_in_use() {
   [ -s "$MITM_CUSTOM" ] && grep -qvE '^[[:space:]]*(#|$)' "$MITM_CUSTOM"
}

mitm_lan_ip() {
   local ip
   ip=$(uci -q get network.lan.ipaddr 2>/dev/null | awk -F '/' '{print $1}' | awk '{print $1}')
   [ -z "$ip" ] && ip="0.0.0.0"
   echo "$ip"
}

update_override() {
   local section="$1" force="$2" enabled name url file source
   config_get_bool enabled "$section" "enabled" 1
   config_get name "$section" "name"
   config_get url "$section" "url"
   config_get source "$section" "source" "url"
   [ "$enabled" -eq 1 ] || return 0
   [ -n "$name" ] || return 0
   file=$(section_override_file "$section" "$name")
   # Local file imports are written by LuCI; do not overwrite on update.
   if [ "$source" = "file" ]; then
      [ -s "$file" ] || LOG_WARN "MITM Override【${name}】Local File Missing"
      return 0
   fi
   [ -n "$url" ] || return 0
   case "$url" in
      http://*|https://*) ;;
      *) LOG_WARN "MITM Override【${name}】Invalid URL, Skip..."; return 0 ;;
   esac
   [ "$force" != "1" ] && [ -s "$file" ] && return 0
   mkdir -p "$MITM_OVERRIDE_DIR"
   LOG_OUT "Downloading MITM Override【${name}】..."
   DOWNLOAD_FILE_CURL "$url" "$file" "$file"
   case "$?" in
      0) LOG_OUT "MITM Override【${name}】Download Successful" ;;
      2) LOG_OUT "MITM Override【${name}】Not Modified" ;;
      *) LOG_ERROR "MITM Override【${name}】Download Failed" ;;
   esac
}

collect_override() {
   local section="$1" enabled name file
   config_get_bool enabled "$section" "enabled" 1
   config_get name "$section" "name"
   [ "$enabled" -eq 1 ] && [ -n "$name" ] || return 0
   file=$(section_override_file "$section" "$name")
   [ -s "$file" ] && OVERRIDE_ARGS+=(--override "$file")
   return 0
}

build_override_args() {
   OVERRIDE_ARGS=()
   mitm_custom_in_use && OVERRIDE_ARGS+=(--override "$MITM_CUSTOM")
   weatherkit_enabled && [ -s "$MITM_WEATHERKIT" ] && OVERRIDE_ARGS+=(--override "$MITM_WEATHERKIT")
   config_load "openclash"
   config_foreach collect_override "mitm_override"
   local hosts
   hosts=$(uci_get_config "mitm_hosts")
   [ -n "$hosts" ] && OVERRIDE_ARGS+=(--hosts "$hosts")
}

write_manifest() {
   local tmp="${MITM_MANIFEST}.tmp" hosts h
   _manifest_override() {
      local section="$1" enabled name file
      config_get_bool enabled "$section" "enabled" 1
      config_get name "$section" "name"
      [ "$enabled" -eq 1 ] && [ -n "$name" ] || return 0
      file=$(section_override_file "$section" "$name")
      [ -s "$file" ] && printf 'override=%s\n' "$file"
      return 0
   }
   {
      if mitm_custom_in_use; then
         printf 'override=%s\n' "$MITM_CUSTOM"
      fi
      if weatherkit_enabled && [ -s "$MITM_WEATHERKIT" ]; then
         printf 'override=%s\n' "$MITM_WEATHERKIT"
      fi
      config_load "openclash"
      config_foreach _manifest_override "mitm_override"
      hosts=$(uci_get_config "mitm_hosts")
      if [ -n "$hosts" ]; then
         printf '%s\n' "$hosts" | tr ', \t' '\n' | while IFS= read -r h; do
            if [ -n "$h" ]; then
               printf 'host=%s\n' "$h"
            fi
         done
      fi
   } > "$tmp" && mv -f "$tmp" "$MITM_MANIFEST"
}

ensure_ca() {
   [ -s "$MITM_CA_CERT" ] && [ -s "$MITM_CA_KEY" ] && return 0
   mkdir -p "$MITM_DIR"
   chmod 700 "$MITM_DIR"
   if "$MITM_BIN" gen-ca --cert "$MITM_CA_CERT" --key "$MITM_CA_KEY" >/dev/null 2>&1; then
      LOG_TIP "MITM Root Certificate Generated, Please Install And Trust It On Your Devices"
      return 0
   fi
   LOG_ERROR "MITM Root Certificate Generate Failed"
   return 1
}

# Patch the mihomo config in place. Returns non-zero when MITM is not active.
cmd_patch() {
   local config="$1" src out line
   mitm_enabled || return 1
   if [ ! -x "$MITM_BIN" ]; then
      LOG_WARN "MITM Engine Not Found【${MITM_BIN}】, Please Download It In The HTTP(S) Rewrite Page, Skip..."
      return 1
   fi
   ensure_ca || return 1
   generate_weatherkit_override
   config_load "openclash"
   config_foreach update_override "mitm_override" 0
   build_override_args
   if [ ${#OVERRIDE_ARGS[@]} -eq 0 ]; then
      LOG_WARN "No MITM Override Or Hostname Configured, Skip HTTP(S) Rewrite..."
      return 1
   fi
   src=$(uci_get_config "mitm_src")
   out=$("$MITM_BIN" clash-patch --config "$config" "${OVERRIDE_ARGS[@]}" \
      --src "$src" \
      --engine-port "$(uci_get_config "mitm_port" || echo 7899)" \
      --out-port "$(uci_get_config "mitm_out_port" || echo 7898)" \
      --block-quic="$([ "$(uci_get_config "mitm_block_quic" || echo 1)" = "1" ] && echo true || echo false)" 2>&1)
   local ret=$?
   while IFS= read -r line; do
      [ -z "$line" ] && continue
      case "$line" in
         WARN*) LOG_WARN "MITM: ${line#WARN }" ;;
         OK*) LOG_OUT "MITM Config Patched:【${line#OK }】" ;;
         *) LOG_ERROR "MITM: ${line}" ;;
      esac
   done <<EOF
$out
EOF
   [ "$ret" -eq 0 ] || return 1
   grep -q "openclash-mitm-out" "$config"
}

# Replaces the shell so procd supervises the engine itself.
cmd_run() {
   local cert_port max_body skip_verify lan_ip cert_listen=""
   generate_weatherkit_override
   write_manifest
   cert_port=$(uci_get_config "mitm_cert_port" || echo 7900)
   max_body=$(uci_get_config "mitm_max_body_size" || echo 4)
   skip_verify=$(uci_get_config "mitm_skip_cert_verify" || echo 0)
   if [ "$cert_port" != "0" ]; then
      lan_ip=$(mitm_lan_ip)
      if [ -n "$lan_ip" ] && [ "$lan_ip" != "0.0.0.0" ]; then
         cert_listen="${lan_ip}:${cert_port}"
      else
         cert_listen=":${cert_port}"
      fi
   fi
   mkdir -p "${MITM_DIR}/scripts" "${MITM_DIR}/store"
   # Align engine logs with system clock (OpenWrt often lacks /tmp/localtime for Go).
   if [ -z "$TZ" ]; then
      TZ=$(uci -q get system.@system[0].timezone 2>/dev/null || cat /etc/TZ 2>/dev/null || true)
      [ -n "$TZ" ] && export TZ
   fi
   exec "$MITM_BIN" run \
      --listen "127.0.0.1:$(uci_get_config "mitm_port" || echo 7899)" \
      --upstream "127.0.0.1:$(uci_get_config "mitm_out_port" || echo 7898)" \
      --cert-listen "$cert_listen" \
      --ca-cert "$MITM_CA_CERT" --ca-key "$MITM_CA_KEY" \
      --max-body-size "$((max_body * 1024 * 1024))" \
      --skip-server-cert-verify="$([ "$skip_verify" = "1" ] && echo true || echo false)" \
      --script-dir "${MITM_DIR}/scripts" \
      --store-dir "${MITM_DIR}/store" \
      --log-file "$MITM_LOG" \
      --log-level "$(uci_get_config "mitm_log_level" || echo info)" \
      --manifest "$MITM_MANIFEST"
}

engine_pids() {
   unify_ps_pids "${MITM_BIN} run"
}

# Send SIGHUP so the running engine hot-reloads overrides without dropping connections.
reload_engine() {
   local pid
   generate_weatherkit_override
   write_manifest
   for pid in $(engine_pids); do
      kill -HUP "$pid" 2>/dev/null
   done
}

# procd respawns the instance with the new binary or certificate.
restart_engine() {
   local pid
   for pid in $(engine_pids); do
      kill "$pid" 2>/dev/null
   done
}

cmd_regen_ca() {
   [ -x "$MITM_BIN" ] || { LOG_ERROR "MITM Engine Not Found【${MITM_BIN}】"; return 1; }
   mkdir -p "$MITM_DIR"
   chmod 700 "$MITM_DIR"
   if "$MITM_BIN" gen-ca --force --cert "$MITM_CA_CERT" --key "$MITM_CA_KEY" >/dev/null 2>&1; then
      LOG_TIP "MITM Root Certificate Regenerated, Please Reinstall And Trust It On Your Devices"
      restart_engine
   else
      LOG_ERROR "MITM Root Certificate Regenerate Failed"
      return 1
   fi
}

cmd_update() {
   generate_weatherkit_override
   if weatherkit_enabled; then
      rm -f "${MITM_DIR}/scripts"/WeatherKit.*.js
   fi
   config_load "openclash"
   config_foreach update_override "mitm_override" 1
   return 0
}

# Remove downloaded overrides that no longer have a UCI section.
cmd_clean() {
   local keep="" f
   collect_name() {
      local section="$1" name
      config_get name "$section" "name"
      [ -n "$name" ] && keep="${keep} $(section_override_file "$section" "$name")"
      return 0
   }
   config_load "openclash"
   config_foreach collect_name "mitm_override"
   for f in "$MITM_OVERRIDE_DIR"/*.stoverride; do
      [ -e "$f" ] || continue
      case " $keep " in
         *" $f "*) ;;
         *) rm -f "$f" ;;
      esac
   done
}

cmd_core_download() {
   local cpu branch cdn url tmp="/tmp/openclash_mitm.tar.gz"
   cpu=$(uci_get_config "core_version" || echo 0)
   if [ "$cpu" = "0" ]; then
      LOG_ERROR "Please Select The Core Compiled Version In Plugin Settings First"
      return 1
   fi
   branch=$(uci_get_config "release_branch" || echo master)
   cdn=$(uci_get_config "github_address_mod" || echo 0)
   url="${2:-$(uci_get_config "mitm_engine_url")}"
   url="${url//\{arch\}/$cpu}"
   if [ -z "$url" ]; then
      case "$cdn" in
         0|*raw.githubusercontent.com*) url="https://raw.githubusercontent.com/tactfullotto/OpenClash/core/${branch}/mitm/openclash-mitm-${cpu}.tar.gz" ;;
         https://cdn.jsdelivr.net/|https://fastly.jsdelivr.net/|https://testingcf.jsdelivr.net/)
            url="${cdn}gh/tactfullotto/OpenClash@core/${branch}/mitm/openclash-mitm-${cpu}.tar.gz" ;;
         *) url="${cdn}https://raw.githubusercontent.com/tactfullotto/OpenClash/core/${branch}/mitm/openclash-mitm-${cpu}.tar.gz" ;;
      esac
   fi
   LOG_TIP "MITM Engine Downloading..."
   rm -f "$tmp"
   SHOW_DOWNLOAD_PROGRESS=1 DOWNLOAD_FILE_CURL "$url" "$tmp" "$MITM_BIN"
   case "$?" in
      0) ;;
      2) LOG_TIP "MITM Engine Has Not Been Updated"; return 0 ;;
      *) LOG_ERROR "MITM Engine Download Failed, Please Download And Upload Manually"; return 1 ;;
   esac
   rm -rf /tmp/openclash_mitm_extract && mkdir -p /tmp/openclash_mitm_extract
   if ! tar zxf "$tmp" -C /tmp/openclash_mitm_extract 2>/dev/null || ! /tmp/openclash_mitm_extract/openclash-mitm version >/dev/null 2>&1; then
      LOG_ERROR "MITM Engine Verification Failed"
      rm -rf "$tmp" /tmp/openclash_mitm_extract
      return 1
   fi
   mkdir -p "$(dirname "$MITM_BIN")"
   mv -f /tmp/openclash_mitm_extract/openclash-mitm "$MITM_BIN" && chmod 755 "$MITM_BIN"
   rm -rf "$tmp" /tmp/openclash_mitm_extract
   LOG_TIP "MITM Engine Update Successful【$("$MITM_BIN" version)】"
   restart_engine
}

cmd_status() {
   local version="" running=0
   [ -x "$MITM_BIN" ] && version=$("$MITM_BIN" version 2>/dev/null)
   [ -n "$(engine_pids)" ] && running=1
   echo "version=${version}"
   echo "running=${running}"
   [ -s "$MITM_CA_CERT" ] && [ -s "$MITM_CA_KEY" ] && [ -x "$MITM_BIN" ] && \
      "$MITM_BIN" ca-info --cert "$MITM_CA_CERT" --key "$MITM_CA_KEY" 2>/dev/null
}

cmd_clear_log() {
   : > "$MITM_LOG"
}

case "$1" in
   patch) cmd_patch "$2" ;;
   run) cmd_run ;;
   reload) reload_engine ;;
   update) cmd_update ;;
   clean) cmd_clean ;;
   clear-log) cmd_clear_log ;;
   regen-ca) cmd_regen_ca ;;
   core-download) cmd_core_download "$@" ;;
   status) cmd_status ;;
   enabled) mitm_enabled && [ -x "$MITM_BIN" ] ;;
   *)
      echo "usage: $0 {patch <config>|run|reload|update|clean|clear-log|regen-ca|core-download [url]|status|enabled}"
      exit 2
      ;;
esac
