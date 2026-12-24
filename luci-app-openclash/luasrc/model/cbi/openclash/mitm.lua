
local SYS = require "luci.sys"
local HTTP = require "luci.http"
local DISP = require "luci.dispatcher"
local UTIL = require "luci.util"
local IP = require "luci.ip"
local fs = require "luci.openclash"

local MITM_SH = "/usr/share/openclash/openclash_mitm.sh"
local MITM_CUSTOM = "/etc/openclash/custom/openclash_custom_mitm.stoverride"
local MITM_LOG = "/tmp/openclash_mitm.log"

font_green = [[<b style=color:green>]]
font_red = [[<b style=color:red>]]
font_off = [[</b>]]
bold_on = [[<strong>]]
bold_off = [[</strong>]]

local status = {}
for line in (SYS.exec(MITM_SH .. " status 2>/dev/null") or ""):gmatch("[^\n]+") do
	local k, v = line:match("^([%w_]+)=(.*)$")
	if k then status[k] = v end
end

local lan_ip = fs.lanip()
local cert_port = fs.uci_get_config("config", "mitm_cert_port") or "7900"

m = Map("openclash", translate("HTTP(S) Rewrite"))
m.pageaction = false
m.description = translate("Decrypt the HTTPS traffic of selected hosts with a local root certificate and rewrite it with Stash override (.stoverride) rules, the rewritten traffic still follows the rules of the current config.")..
"<br/>"..translate("JavaScript http.script is supported (Stash APIs: $request, $response, $done, $persistentStore, $httpClient, $notification). script-providers are cached under /etc/openclash/mitm/scripts/")

s = m:section(TypedSection, "openclash")
s.anonymous = true

s:tab("settings", translate("General Settings"))
s:tab("cert", translate("Root Certificate"))
s:tab("weatherkit", translate("WeatherKit"))
s:tab("import", translate("Import Override"))
s:tab("custom", translate("Custom Override"))
s:tab("log", translate("Logs"))

---- General Settings
o = s:taboption("settings", Flag, "mitm_enable", font_red..bold_on..translate("Enable HTTP(S) Rewrite")..bold_off..font_off)
o.description = translate("Take Effect After Restart, Recommended With Fake-IP Mode Or Sniffer Enabled So The Hostname Is Known")
o.default = 0

o = s:taboption("settings", DummyValue, "_mitm_engine", translate("Engine Version"))
o.rawhtml = true
o.value = (status.version and status.version ~= "") and
	(font_green..bold_on..status.version..bold_off..font_off.." "..((status.running == "1") and translate("Running") or translate("Not Running"))) or
	(font_red..bold_on..translate("Not Installed")..bold_off..font_off)

o = s:taboption("settings", Value, "mitm_engine_url", translate("Engine Download URL"))
o.placeholder = "https://raw.githubusercontent.com/tactfullotto/OpenClash/core/master/mitm/openclash-mitm-{arch}.tar.gz"
o.description = translate("Leave Empty To Use The Official Core Branch, {arch} Is Replaced With The Core Compiled Version Of Plugin Settings")

o = s:taboption("settings", Button, "_mitm_core_download", translate("Download Engine"))
o.inputtitle = translate("Check And Update")
o.inputstyle = "reload"
o.description = translate("Download The Engine Matching The Core Compiled Version Of Plugin Settings, Or Upload It Manually To").." /etc/openclash/core/openclash_mitm"
o.write = function(self, section)
	local url = HTTP.formvalue("cbid.openclash."..section..".mitm_engine_url") or ""
	if url ~= "" and not url:match("^https?://") then
		url = ""
	end
	SYS.call(MITM_SH .. " core-download " .. UTIL.shellquote(url) .. " >/dev/null 2>&1 &")
	HTTP.redirect(DISP.build_url("admin", "services", "openclash"))
end

o = s:taboption("settings", DynamicList, "mitm_src", translate("Decrypted Devices"))
o.datatype = "ipmask"
o.description = translate("Only Decrypt And Rewrite The Traffic Of These LAN Devices (IP Or CIDR), Leave Empty For All Devices")
IP.neighbors({ family = 4 }, function(n)
	if n.mac and n.dest then
		o:value(n.dest:string(), "%s%s" %{ n.dest:string(), n.hostname and " [".. n.hostname .."]" or "" })
	end
end)

o = s:taboption("settings", DynamicList, "mitm_hosts", translate("Extra MITM Hostnames"))
o.description = translate("Appended To The http.mitm Lists Of The Overrides, Supports * And ? Wildcards, - Prefix Excludes")
o.placeholder = "api.example.com"

o = s:taboption("settings", Flag, "mitm_block_quic", translate("Block QUIC Of Decrypted Hosts"))
o.description = translate("Reject UDP/443 To Decrypted Hosts So Clients Fall Back To TCP, Otherwise HTTP/3 Traffic Bypasses The Rewrite")
o.default = 1

o = s:taboption("settings", Flag, "mitm_skip_cert_verify", translate("Skip Server Certificate Verify"))
o.description = font_red..bold_on..translate("Not Recommended, Do Not Verify The Certificates Of The Real Servers")..bold_off..font_off
o.default = 0

o = s:taboption("settings", Value, "mitm_max_body_size", translate("Max Body Size For Body Rewrite (MB)"))
o.datatype = "range(1,64)"
o.default = "4"

o = s:taboption("settings", Value, "mitm_port", translate("Engine Port"))
o.datatype = "port"
o.default = "7899"
o.description = translate("Please Make Sure Ports Available")

o = s:taboption("settings", Value, "mitm_out_port", translate("Engine Outbound Listener Port"))
o.datatype = "port"
o.default = "7898"
o.description = translate("Decrypted Traffic Re-enters The Core From This Local Listener To Follow The Config Rules")

o = s:taboption("settings", ListValue, "mitm_log_level", translate("Log Level"))
o:value("info", translate("Info Mode"))
o:value("warn", translate("Warning Mode"))
o:value("error", translate("Error Mode"))
o:value("debug", translate("Debug Mode"))
o.default = "info"

---- Root Certificate
o = s:taboption("cert", DummyValue, "_mitm_ca", translate("Certificate Info"))
o.rawhtml = true
if status.sha1 then
	o.value = translate("Name")..": "..bold_on..UTIL.pcdata(status.name or "")..bold_off.."<br/>"..
		"SHA-1: <code>"..UTIL.pcdata(status.sha1).."</code><br/>"..
		translate("Expire Time")..": "..UTIL.pcdata(status.not_after or "")
else
	o.value = font_red..bold_on..translate("Not Generated, It Will Be Generated Automatically On Start")..bold_off..font_off
end

o = s:taboption("cert", Value, "mitm_cert_port", translate("Certificate Page Port"))
o.datatype = "port"
o.default = "7900"
o.description = translate("Open This Page With The Phone To Install The Certificate, 0 Disables The Page")..": "..
	"<a href='http://"..lan_ip..":"..cert_port.."/' target='_blank'>http://"..lan_ip..":"..cert_port.."/</a>"..
	"<br/>"..translate("iOS: Install The Profile, Then Enable Full Trust In Settings - General - About - Certificate Trust Settings")..
	"<br/>"..translate("Android 7+: Apps Do Not Trust User Certificates By Default, Only Browsers And Apps That Opt In Can Be Decrypted, Global Effect Requires Root")

o = s:taboption("cert", DummyValue, "_mitm_ca_download", translate("Download Certificate"))
o.rawhtml = true
local ca_base = DISP.build_url("admin", "services", "openclash", "mitm_ca")
o.value = "<div class='oc' style='display:flex;flex-wrap:wrap;gap:8px;'>"..
	"<a class='btn cbi-button cbi-button-apply' href='"..ca_base.."?format=crt'>"..translate("Download").." (.crt)</a>"..
	"<a class='btn cbi-button cbi-button-apply' href='"..ca_base.."?format=pem'>"..translate("Download").." (.pem)</a>"..
	"<a class='btn cbi-button cbi-button-apply' href='"..ca_base.."?format=mobileconfig'>"..translate("iOS Profile").." (.mobileconfig)</a>"..
	"</div>"..
	"<div style='margin-top:8px;'>"..translate("Prefer the phone page for guided installation")..": "..
	"<a href='http://"..lan_ip..":"..cert_port.."/' target='_blank'>http://"..lan_ip..":"..cert_port.."/</a></div>"

o = s:taboption("cert", Button, "_mitm_regen_ca", translate("Regenerate Certificate"))
o.inputtitle = translate("Regenerate")
o.inputstyle = "reset"
o.description = font_red..bold_on..translate("All Devices Need To Reinstall And Trust The New Certificate")..bold_off..font_off
o.write = function()
	SYS.call(MITM_SH .. " regen-ca >/dev/null 2>&1")
	HTTP.redirect(DISP.build_url("admin", "services", "openclash", "mitm"))
end

---- Built-in iRingo WeatherKit
o = s:taboption("weatherkit", Flag, "mitm_weatherkit_enable", font_green..bold_on..translate("Enable iRingo WeatherKit")..bold_off..font_off)
o.description = translate("Built-in Apple Weather enhancement for iOS 18+, iPadOS 18+, macOS 15+, and watchOS 11+ (unlock all data sets, replace weather/alerts/AQI, add next-hour precipitation). Configure directly here without BoxJs; please disable duplicate WeatherKit entries in Override Subscriptions. First enable/disable requires Apply Settings; parameter changes take effect immediately via Commit Settings.")..
	"<br/>"..translate("Official Guide")..": <a href='https://nsringo.github.io/guide/Weather/weather-kit.html' target='_blank'>https://nsringo.github.io/guide/Weather/weather-kit.html</a>"
o.default = 0

o = s:taboption("weatherkit", ListValue, "mitm_wk_channel", translate("WeatherKit Version"))
o:value("v4", translate("v4.0.0-beta5 (Recommended, Supports API v2 + v3 / iOS 18-26+)"))
o:value("v3", translate("v3.3.2 (Stable, API v2 Only)"))
o.default = "v4"
o:depends("mitm_weatherkit_enable", "1")
o.description = translate("Newer iOS versions request /api/v3/weather/, which requires v4.0.0-beta5")

o = s:taboption("weatherkit", MultiValue, "mitm_wk_datasets", translate("WeatherKit DataSets"))
o.widget = "checkbox"
o.default = "airQuality currentWeather forecastDaily forecastHourly forecastNextHour weatherAlerts"
o.rmempty = false
o.remove = function(self, section)
	self.map:set(section, self.option, "")
end
o:value("airQuality", translate("Air Quality").." (airQuality)")
o:value("currentWeather", translate("Current Weather").." (currentWeather)")
o:value("forecastDaily", translate("Daily Forecast").." (forecastDaily)")
o:value("forecastHourly", translate("Hourly Forecast").." (forecastHourly)")
o:value("forecastNextHour", translate("Next Hour Precipitation").." (forecastNextHour)")
o:value("weatherAlerts", translate("Weather Alerts").." (weatherAlerts)")
o:depends("mitm_weatherkit_enable", "1")
o.description = translate("Select WeatherKit data sets to parse and enhance; unselected slots pass through Apple's original data")

o = s:taboption("weatherkit", Value, "mitm_wk_weather_replace", translate("Weather Replace Scope (Regex)"))
o.default = "CN"
o.placeholder = "CN"
o:depends("mitm_weatherkit_enable", "1")
o.description = translate("Country/region code regular expression for replacing weather data; defaults to CN (Mainland China)")

o = s:taboption("weatherkit", ListValue, "mitm_wk_weather_provider", translate("Weather Data Provider"))
o:value("ColorfulClouds", translate("ColorfulClouds (Default)"))
o:value("QWeather", translate("QWeather (Requires Host & Token)"))
o:value("WeatherKit", translate("WeatherKit (Keep Apple Original)"))
o.default = "ColorfulClouds"
o:depends("mitm_weatherkit_enable", "1")
o.description = translate("Provider used to replace current weather, hourly forecast, and 10-day daily forecast")

o = s:taboption("weatherkit", ListValue, "mitm_wk_alerts_provider", translate("Weather Alerts Provider"))
o:value("QWeatherWeb", translate("QWeather Web (Default, No Token Needed)"))
o:value("QWeather", translate("QWeather API (Requires Host & Token)"))
o:value("ColorfulClouds", translate("ColorfulClouds API (Requires Token)"))
o:value("WeatherKit", translate("WeatherKit (Do Not Modify)"))
o.default = "QWeatherWeb"
o:depends("mitm_weatherkit_enable", "1")
o.description = translate("Provider used to enhance weather alerts")

o = s:taboption("weatherkit", ListValue, "mitm_wk_nexthour_provider", translate("Next Hour Precipitation Provider"))
o:value("ColorfulClouds", translate("ColorfulClouds (Default)"))
o:value("QWeather", translate("QWeather (Requires Host & Token)"))
o:value("WeatherKit", translate("WeatherKit (Do Not Add)"))
o.default = "ColorfulClouds"
o:depends("mitm_weatherkit_enable", "1")
o.description = translate("Provider used to supply minute-by-minute next-hour precipitation")

o = s:taboption("weatherkit", ListValue, "mitm_wk_pollutants_provider", translate("Current Pollutants Provider"))
o:value("ColorfulClouds", translate("ColorfulClouds (Default)"))
o:value("QWeather", translate("QWeather (Requires Host & Token)"))
o.default = "ColorfulClouds"
o:depends("mitm_weatherkit_enable", "1")
o.description = translate("Provider used to fill missing air pollutant concentrations")

o = s:taboption("weatherkit", MultiValue, "mitm_wk_aq_index_replace", translate("Air Quality Index Replace Targets"))
o.widget = "checkbox"
o.default = "HJ6332012"
o.rmempty = false
o.remove = function(self, section)
	self.map:set(section, self.option, "")
end
o:value("HJ6332012", translate("China AQI").." (HJ6332012)")
o:value("EPA_NowCast", translate("US AQI").." (EPA_NowCast)")
o:value("EU.EAQI", translate("EU EAQI").." (EU.EAQI)")
o:value("UBA", translate("Germany LQI").." (UBA)")
o:value("CA.AQHI", translate("Canada AQHI").." (CA.AQHI)")
o:value("SG.NEA", translate("Singapore PSI").." (SG.NEA)")
o:value("DAQI", translate("UK DAQI").." (DAQI)")
o:value("FR.ATMO", translate("France IQA").." (FR.ATMO)")
o:value("KR.CAI", translate("Korea CAI").." (KR.CAI)")
o:value("AT.AQI", translate("Austria AQI").." (AT.AQI)")
o:value("BE.BelAQI", translate("Belgium BelAQI").." (BE.BelAQI)")
o:value("IE.AQIH", translate("Ireland AQIH").." (IE.AQIH)")
o:value("CZ.AQI", translate("Czech AQI").." (CZ.AQI)")
o:value("NL.LKI", translate("Netherlands LKI").." (NL.LKI)")
o:value("CH.KBI", translate("Switzerland KBI").." (CH.KBI)")
o:value("ES.MITECO", translate("Spain ICA").." (ES.MITECO)")
o:value("ICARS", translate("Mexico ICARS").." (ICARS)")
o:value("NAQI", translate("India NAQI").." (NAQI)")
o:depends("mitm_weatherkit_enable", "1")
o.description = translate("Replace the air quality index for the selected regional AQI standards")

o = s:taboption("weatherkit", ListValue, "mitm_wk_aq_index_provider", translate("Air Quality Index Provider"))
o:value("Calculate", translate("iRingo Built-in Algorithm (Default)"))
o:value("ColorfulCloudsUS", translate("ColorfulClouds US AQI (2018-09)"))
o:value("ColorfulCloudsCN", translate("ColorfulClouds CN AQI (2012-02)"))
o:value("QWeather", translate("QWeather CN AQI (2012-02)"))
o.default = "Calculate"
o:depends("mitm_weatherkit_enable", "1")
o.description = translate("Source used to calculate or replace the air quality index")

o = s:taboption("weatherkit", ListValue, "mitm_wk_aq_algorithm", translate("Built-in AQI Algorithm"))
o:value("EU_EAQI", translate("EU EAQI (ETC HE Report 2024/17, Default)"))
o:value("WAQI_InstantCast_US", translate("US InstantCast (EPA-454/B-24-002)"))
o:value("WAQI_InstantCast_CN", translate("CN InstantCast (HJ 633-2012)"))
o:value("WAQI_InstantCast_CN_25_DRAFT", translate("CN InstantCast (HJ 633 2025 Draft)"))
o:value("UBA", translate("Germany LQI (FB001846)"))
o:value("CA_AQHI", translate("Canada AQHI"))
o:value("HK_AQHI", translate("Hong Kong AQHI"))
o:value("AQHI_Multi_CN", translate("AQHI-Multi (China)"))
o:value("AQHI_Multi_CN_HK", translate("AQHI-Multi (China + Hong Kong)"))
o:value("CN_DEATH_AQHI", translate("China Mortality Risk AQHI"))
o:value("CN_DEATH_HK_AQHI", translate("China Mortality Risk + Hong Kong AQHI"))
o:value("None", translate("None (Do Not Convert)"))
o.default = "EU_EAQI"
o:depends("mitm_weatherkit_enable", "1")
o.description = translate("Local AQI calculation algorithm used when Air Quality Index Provider is iRingo Built-in Algorithm")

o = s:taboption("weatherkit", Flag, "mitm_wk_aq_force_primary", translate("Force Primary Pollutant"))
o.default = 1
o:depends("mitm_weatherkit_enable", "1")
o.description = translate("Ignore China HJ 633-2012 AQI > 50 threshold and always display the highest-IAQI pollutant as primary")

o = s:taboption("weatherkit", Flag, "mitm_wk_aq_allow_overrange", translate("Allow AQI Over 500"))
o.default = 1
o:depends("mitm_weatherkit_enable", "1")
o.description = translate("Allow US and CN AQI values to exceed 500")

o = s:taboption("weatherkit", Value, "mitm_wk_caiyun_token", translate("ColorfulClouds API Token"))
o.placeholder = translate("Leave empty to use built-in default")
o.rmempty = true
o:depends("mitm_weatherkit_enable", "1")
o.description = translate("Optional. Do not enter a free developer token if you need minute-by-minute precipitation")

o = s:taboption("weatherkit", Value, "mitm_wk_qweather_host", translate("QWeather API Host"))
o.default = "devapi.qweather.com"
o.placeholder = "devapi.qweather.com"
o:depends("mitm_weatherkit_enable", "1")
o.description = translate("API hostname assigned by QWeather for your subscription")

o = s:taboption("weatherkit", Value, "mitm_wk_qweather_token", translate("QWeather API Token"))
o.placeholder = translate("Optional, required when using QWeather API")
o.rmempty = true
o:depends("mitm_weatherkit_enable", "1")

o = s:taboption("weatherkit", Value, "mitm_wk_waqi_token", translate("WAQI API Token"))
o.placeholder = translate("Optional, enables WAQI advanced API")
o.rmempty = true
o:depends("mitm_weatherkit_enable", "1")

o = s:taboption("weatherkit", ListValue, "mitm_wk_storage", translate("Config Priority"))
o:value("Argument", translate("OpenClash Panel First (Fallback to BoxJs & Built-in)"))
o:value("PersistentStore", translate("BoxJs First (Fallback to Panel & Built-in)"))
o:value("database", translate("Script Built-in Defaults Only"))
o.default = "Argument"
o:depends("mitm_weatherkit_enable", "1")
o.description = translate("Choose whether parameters configured on this page or BoxJs take precedence")

o = s:taboption("weatherkit", ListValue, "mitm_wk_log_level", translate("WeatherKit Script Log Level"))
o:value("WARN", "WARN")
o:value("OFF", "OFF")
o:value("ERROR", "ERROR")
o:value("INFO", "INFO")
o:value("DEBUG", "DEBUG")
o:value("ALL", "ALL")
o.default = "WARN"
o:depends("mitm_weatherkit_enable", "1")
o.description = translate("Keep WARN for daily use; raise to INFO or DEBUG only when troubleshooting")

o = s:taboption("weatherkit", Flag, "mitm_wk_block_apple_asn_quic", translate("Block All Apple ASN QUIC"))
o.default = 0
o:depends("mitm_weatherkit_enable", "1")
o.description = translate("Not recommended. OpenClash MITM already fast-rejects UDP/443 for weatherkit.apple.com; enabling this adds global Apple ASN (714/6185) QUIC REJECT-DROP")

---- Import Override (file / subscription URL)
o = s:taboption("import", DummyValue, "_mitm_import", translate("Import Override"))
o.template = "openclash/mitm_import"
o.description = translate("Import a Stash .stoverride from a local file or a subscription URL (for example iRingo.WeatherKit.stoverride)")

---- Custom Override
custom = s:taboption("custom", Value, "_mitm_custom")
custom.template = "cbi/tvalue"
custom.rows = 30
custom.wrap = "off"
custom.description = translate("Stash Override Syntax, Takes Precedence Over The Subscribed Overrides")
function custom.cfgvalue(self, section)
	return fs.readfile(MITM_CUSTOM) or ""
end
function custom.write(self, section, value)
	if value then
		value = value:gsub("\r\n?", "\n")
		if value ~= fs.readfile(MITM_CUSTOM) then
			fs.writefile(MITM_CUSTOM, value)
		end
	end
	return true
end

---- Logs (live view: open at bottom, clear / auto-refresh)
o = s:taboption("log", DummyValue, "_mitm_log_view")
o.rawhtml = true
o.template = "openclash/mitm_log"

-- [[ Override Subscriptions / Imports ]] --
ov = m:section(TypedSection, "mitm_override", translate("Override Subscriptions"),
	translate("Stash Override (.stoverride) rules imported from file or subscription URL. Remote URLs are downloaded on start if missing; use Update Overrides to refresh. Local file imports are kept as-is."))
ov.anonymous = true
ov.addremove = true
ov.sortable = true
ov.template = "cbi/tblsection"
ov.rmempty = false

o = ov:option(Flag, "enabled", translate("Enable"))
o.rmempty = false
o.default = o.enabled
o.cfgvalue = function(...)
	return Flag.cfgvalue(...) or "1"
end

local function mitm_override_target(name)
	local safe = name:gsub("[^%w%._%-]", "_"):sub(1, 48)
	if safe == "" then safe = "override" end
	local hash = SYS.exec("printf '%s' " .. UTIL.shellquote(name) .. " | md5sum | cut -c1-8"):gsub("%s+$", "")
	return "/etc/openclash/mitm/overrides/" .. safe .. "_" .. hash .. ".stoverride"
end

o = ov:option(Value, "name", translate("Override Name"))
o.rmempty = false
o.placeholder = "iRingo.WeatherKit"
function o.validate(self, value, section)
	if not value or value == "" then
		return nil, translate("Override Name")..": "..translate("Not Null")
	end
	return value
end
function o.write(self, section, value)
	if (m.uci:get("openclash", section, "source") or "url") == "file" and (m.uci:get("openclash", section, "path") or "") == "" then
		local old_name = m.uci:get("openclash", section, "name") or ""
		if old_name ~= "" then
			local old_path = mitm_override_target(old_name)
			if fs.isfile(old_path) then
				m.uci:set("openclash", section, "path", old_path)
			end
		end
	end
	return Value.write(self, section, value)
end

o = ov:option(ListValue, "source", translate("Source"))
o:value("url", translate("Subscribe Link"))
o:value("file", translate("Upload File"))
o.default = "url"

o = ov:option(Value, "url", translate("Override URL"))
o.rmempty = true
o.placeholder = "https://github.com/NSRingo/WeatherKit/releases/latest/download/iRingo.WeatherKit.stoverride"
o.datatype = "string"
function o.validate(self, value, section)
	local src = HTTP.formvalue("cbid.openclash." .. section .. ".source")
		or m.uci:get("openclash", section, "source")
		or "url"
	if src == "file" then
		return value or ""
	end
	if value and value:match("^https?://") then
		return value
	end
	return nil, translate("Override URL")..": "..translate("Please Enter A Valid URL")
end

local t = {
	{Commit, Update, Apply}
}

a = m:section(Table, t)

o = a:option(Button, "Commit", " ")
o.inputtitle = translate("Commit Settings")
o.inputstyle = "apply"
o.write = function()
	m.uci:commit("openclash")
	SYS.call(MITM_SH .. " clean >/dev/null 2>&1")
	SYS.call(MITM_SH .. " reload >/dev/null 2>&1")
end

o = a:option(Button, "Update", " ")
o.inputtitle = translate("Update Overrides")
o.inputstyle = "reload"
o.write = function()
	m.uci:commit("openclash")
	SYS.call("(" .. MITM_SH .. " clean; " .. MITM_SH .. " update; /etc/init.d/openclash restart) >/dev/null 2>&1 &")
	HTTP.redirect(DISP.build_url("admin", "services", "openclash"))
end

o = a:option(Button, "Apply", " ")
o.inputtitle = translate("Apply Settings")
o.inputstyle = "apply"
o.write = function()
	m.uci:set("openclash", "config", "enable", 1)
	m.uci:commit("openclash")
	SYS.call(MITM_SH .. " clean >/dev/null 2>&1")
	SYS.call("/etc/init.d/openclash restart >/dev/null 2>&1 &")
	HTTP.redirect(DISP.build_url("admin", "services", "openclash"))
end

m:append(Template("openclash/toolbar_show"))

return m
