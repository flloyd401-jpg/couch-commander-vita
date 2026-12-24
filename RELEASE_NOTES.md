# Couch Commander Vita v01.20

The network half of Couch Commander as PS Vita homebrew: Smart TVs (Roku, LG webOS, Samsung, Fire TV, Android/Google TV via ADB) and 7 smart-light brands over Wi-Fi, Govee cloud scenes + API key, 14 animated segment themes (Cross play, Circle back keeps playing, Triangle stop/freeze), rooms, OLED/LCD/light themes, animations, system keyboard, peeking-buddy LiveArea, power-state fetch, D-pad power focus. Vita 1000/2000/PSTV, native 960x544. No IR (Vita has no blaster).

New in 01.20: Android power parity. Power state fetches immediately on open, all devices in parallel, network-only: Checking -> On/Off from the device's actual reply, amber No reply after retries. Fire/Android state via signature-only ADB (never an Allow prompt). Aggressive wake: Roku rediscovery, repeated Wake-on-LAN, PowerOn+Home / ADB WAKEUP, 15s probe loop. Settings > Power diagnostics shows per-device state/IP/MAC/last stage.

Install: HENkaku/h-encore/Enso with unsafe homebrew enabled; copy the VPK to the Vita and install in VitaShell. Title ID CCMD00001. Updating: Settings > Check for updates > Download VPK, then install ux0:data/couchcommander/update.vpk in VitaShell - devices and settings are kept.
