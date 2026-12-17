# Family Net

A small control panel for your home network. You open it on your phone and it lets you:

- **List the people** in your house and **assign each device** to a person.
- Give each person a **protection level** (Adult, Teen or Child) and pick **apps and sites to block**.
- **Pause someone's internet** with one tap, on all of their devices at once.
- **Test a website** for a person ("is reddit.com blocked for Sam?") and see **what was blocked recently**.
- **Find devices that skip the filter** (VPNs, custom DNS settings, encrypted DNS).

Family Net runs on a small always-on computer at home (a Raspberry Pi is ideal), next to your Deco mesh.

## How it works

```
  phone / laptop / console
          │  "where is example.com?"  (DNS lookup)
          ▼
  ┌──────────────────────────┐        ┌──────────────────────────┐
  │ Raspberry Pi             │        │ Deco mesh (router)       │
  │  AdGuard Home  ◄─────────┼────────┤  tells every device to   │
  │  (the DNS filter)        │        │  use the Pi for DNS      │
  │  Family Net    ──────────┼───────►│  (optional) blocks paused│
  │  (this app)              │        │  devices outright        │
  └──────────────────────────┘        └──────────────────────────┘
```

- **[AdGuard Home](https://adguard.com/adguard-home/overview.html)** is a free, open-source DNS filter. Before a device can open a website, it has to look up the site's address. The Deco tells every device to do those lookups through the Pi, and AdGuard Home refuses lookups for blocked sites.
- **Family Net** turns your people, devices and settings into AdGuard Home rules. Each person gets their own rule set.
- **Anything not assigned to someone is filtered by default.** A new phone, a friend's tablet, or a phone whose private Wi-Fi address changed gets the *unassigned devices* rules, never the Adult rules. Gaps like these are a common way the Deco's own parental controls get bypassed.
- **Optional Deco connection.** With your Deco owner password, pausing someone also puts their devices on the Deco's own block list. It also lets the Status page find online devices that aren't using the filter.

### What each level does

| | Adult | Teen | Child |
|---|---|---|---|
| Malware & phishing sites blocked | ✓ | ✓ | ✓ |
| Adult sites blocked (AdGuard's adult-site check + the [HaGeZi NSFW](https://github.com/hagezi/dns-blocklists) list) | | ✓ | ✓ |
| VPNs, proxies, Tor and encrypted-DNS services blocked, so they can't be used to get around the filter | | ✓ | ✓ |
| SafeSearch forced on Google, Bing, DuckDuckGo and others | | ✓ | ✓ |
| YouTube Restricted Mode (can be turned off per person) | | ✓ | ✓ |
| iCloud Private Relay, OnlyFans, dating and gambling sites blocked | | ✓ | ✓ |
| Social media and chat apps blocked by default (TikTok, Snapchat, Instagram, Discord, Reddit, X, …) | | | ✓ |

You can block more apps and sites for anyone: about 140 services, grouped into social media, games, streaming, AI chatbots, shopping and more.

## What it can't do (please read)

Filtering at the router only sees traffic that goes through your Wi-Fi *and* uses the filter. It can't see:

1. **Cellular data.** When a phone is off your Wi-Fi, none of this applies. Use **Screen Time** (iPhone) or **Google Family Link** (Android) for that.
2. **A device whose DNS was changed by hand** (for example, set to 8.8.8.8 in its Wi-Fi settings) or **a VPN this filter doesn't know about.** Teen and Child levels block well-known VPN and encrypted-DNS services by name, but a determined user can still find a way around. The Status page's **Find devices skipping the filter** check catches these. On kids' devices, use Screen Time or Family Link to require your approval for new apps, so a VPN app can't be installed without you knowing.
3. **What's inside an app you allow.** If Reddit, X, Discord or Snapchat is allowed, the filter can't see the individual posts inside it. If that's a concern, block the app for that person.

The best protection is two layers: this filter on the network, plus Screen Time or Family Link on each child's device.

### Why the Deco's own controls might have let things through

These are the usual causes, roughly in order of how often they happen:

- **The device wasn't in the child's profile.** iPhones and Android phones use a *private Wi-Fi address* that can change. When it changes, the Deco sees a brand-new device with no restrictions. (Family Net treats unknown devices as restricted instead, and flags private addresses.)
- **A VPN app, iCloud Private Relay, or a browser's "secure DNS" setting** hid the traffic from the router.
- **The phone was on cellular data.**
- **The content was inside an app that was allowed.**

After setup, two places in Family Net help you check: **Status → Find devices skipping the filter**, and each person's **Recently blocked** list.

---

## Setup

Budget about 30–45 minutes. You need:

- **An always-on computer at home.** A Raspberry Pi 3 Model B or newer is plenty, with **64-bit Raspberry Pi OS Lite** and a wired Ethernet connection to one of your Deco units. Any Linux computer works too. Docker Desktop on Mac or Windows doesn't work for this, because the filter can't tell which device is which.
- **The Deco app,** signed in as the owner.

### 1. Set up the Pi

1. Use [Raspberry Pi Imager](https://www.raspberrypi.com/software/) to install **Raspberry Pi OS Lite (64-bit)**. In the Imager's settings, set a username and a strong password, and turn on SSH.
2. Plug the Pi into a spare Ethernet port on any Deco and power it on.
3. In the Deco app, find the Pi under **Clients** and note its IP address (for example `192.168.68.50`).

### 2. Give the Pi a fixed address

- **Deco app → More → Advanced → Address Reservation → add the Pi.** Its address won't change after that.
- Point the Pi's *own* DNS at a public server. Otherwise, once the Deco hands out the Pi as everyone's DNS, the Pi would depend on itself. On the Pi:

  ```sh
  nmcli con show                       # find the wired connection's name, usually "Wired connection 1"
  sudo nmcli con mod "Wired connection 1" ipv4.dns "9.9.9.9 1.1.1.1" ipv4.ignore-auto-dns yes
  sudo nmcli con up "Wired connection 1"
  ```

### 3. Install Docker and Family Net

On the Pi (over SSH):

```sh
curl -fsSL https://get.docker.com | sudo sh
sudo usermod -aG docker $USER        # then log out and back in

sudo apt-get install -y git
git clone https://github.com/jumbomug/family-net.git ~/family-net
cd ~/family-net
cp .env.example .env
openssl rand -base64 24              # copy this output: it's your AGH_PASSWORD
nano .env                            # set FN_ADMIN_PASSWORD and AGH_PASSWORD (Deco settings are optional)
docker compose up -d --build
```

If the repository is private, `git clone` asks for a username and password. Enter your GitHub username, and for the
password a [fine-grained access token](https://github.com/settings/personal-access-tokens/new) limited to this one
repository with read-only **Contents** access. GitHub doesn't accept your normal password here.

Open **http://&lt;pi-ip&gt;:8080** on your phone and sign in. On iPhone, use Share → **Add to Home Screen** so it opens like an app.

At this point nothing is filtered yet, because no device uses the Pi for DNS. That's the next step.

### 4. Point the Deco at the filter

1. **Deco app → More → Advanced → DHCP Server.** Set **Primary DNS** to the Pi's address.
2. **Secondary DNS: leave it empty if the app lets you.** Devices use the secondary server whenever they like, and a public secondary would let them skip your rules. If the app insists on one, enter `1.1.1.3` (Cloudflare for Families). Devices that use it still get adult sites blocked, but not their personal rules.
3. Save, then **restart the main Deco** (the one connected to your modem).
4. Devices switch over the next time they reconnect. Toggle Wi-Fi off and on to speed that up.

### 5. Turn off IPv6 on the Deco

**Deco app → More → Advanced → IPv6 → off.** With IPv6 on, devices can get a second DNS server over IPv6 that skips the filter.

### 6. Set up your family in Family Net

1. **People:** add each person and choose a level. Start strict; you can relax it later.
2. **Devices:** devices appear as they use the filter. Name each one and choose who it belongs to. Each device shows clues to help you tell them apart: who made it (from its network address), what it probably is (a Samsung TV, a PlayStation, an iPhone…), and the apps it uses most. Clues build up as the device uses the internet. Still not sure? Open Family Net on the device itself, and it's marked **this device**. You can also compare the address shown with the device's Wi-Fi details (iPhone: Settings → Wi-Fi → ⓘ next to your network), or connect the Deco (step 7) and tap **Get names from the Deco** to copy the names the Deco app shows.
3. On each child's iPhone, set **Private Wi-Fi Address** for your home network to **Fixed** (or Off), so the phone keeps one address and stays matched to its owner. On Android: Wi-Fi → your network → Privacy → **Use device MAC**.
4. Open the child's page and use **Test a website** to confirm that sites you expect to be blocked really are.
5. **Status** should show the filter on, the blocklists downloaded, and devices using the filter.

### 7. Optional: connect the Deco

Add these to `.env`, then run `docker compose up -d`:

```
DECO_HOST=192.168.68.1        # the main Deco's address
DECO_PASSWORD=...             # the OWNER's TP-Link ID password (manager accounts don't work)
```

Then, on the **Status** page:

1. Tap **Test the connection**. It only reads from the Deco.
2. Pause a test device (for example, your own spare phone) and check that it shows up under the Deco app's **Blocked Clients**. Then resume it.
3. Tap **Find devices skipping the filter**.

Things to know:

- **The Deco allows only one admin login at a time.** Whenever Family Net logs in, which it does only when a pause changes or you press one of these buttons, the Deco app on your phone may be signed out. To avoid that, add a **manager** account in the Deco app (More → Managers) and use that account on your phone day to day.
- **TP-Link doesn't document the Deco's local API,** so a firmware update could break the router-blocking part. If it does, the Status page says so, and pausing keeps working through the filter. If you only want the Deco for device names and the skipping-the-filter check, set `DECO_BLOCK_ON_PAUSE=false`.

---

## Everyday use

- **Pause or resume:** tap the button on someone's card. With the Deco connected, the router block follows within a few seconds.
- **New device?** The People page tells you when devices don't belong to anyone. Until you assign them, they get the unassigned rules, which are always Teen or Child.
- **Pause every unassigned device:** the *Unassigned devices* card has its own pause button. It also pauses TVs and smart-home gadgets you haven't assigned to anyone.

## Keeping it secure

- **Use a strong Family Net password.** Everyone on your Wi-Fi can reach the sign-in page. After five wrong tries, sign-in locks for a while, and the lock gets longer with each failure.
- **AdGuard Home's own admin page only listens on the Pi itself,** so nobody on the Wi-Fi can reach it. To open it yourself: `ssh -L 3000:127.0.0.1:3000 <user>@<pi-ip>`, then browse to http://localhost:3000 and sign in as `familynet` with your `AGH_PASSWORD`. Family Net keeps its rules between marker lines in AdGuard's custom rules; rules you add outside those markers are left alone.
- Keep the Pi's password strong and the Pi somewhere out of the way. If it's unplugged, **the internet stops working for everyone**, which you'd notice right away.

## If something goes wrong

- **No internet for anyone:** the Pi is probably off or broken. In the Deco app, clear the Primary DNS under DHCP Server (set it back to automatic) and restart the main Deco. Then look at the Pi.
- **See what's happening:** `docker compose logs -f familynet` (or `adguardhome`).
- **Check the Deco connection from the command line:** `docker compose exec familynet python -m familynet deco-test`
- **Update:** `cd ~/family-net && git pull && docker compose up -d --build`. Your settings live in `.env`, `data/` and `adguard/`, which git leaves alone.

## For the curious

| File | What it does |
|---|---|
| `familynet/engine.py` | The sync loop: finds devices, builds one AdGuard client per person, applies pauses, talks to the Deco |
| `familynet/adguard.py` | AdGuard Home API client |
| `familynet/deco.py` | Deco local-API connector (via [tplinkrouterc6u](https://github.com/AlexandrErohin/TP-Link-Archer-C6U)) |
| `familynet/policy.py` | What Adult / Teen / Child mean |
| `familynet/web.py`, `templates/` | The control panel |
| `familynet/db.py` | SQLite storage (`data/familynet.db`) |

How a person maps to AdGuard Home:

- Each person becomes one AdGuard Home *persistent client*. It's tagged with an ID like `fn-p3` and holds the IP and MAC addresses of all of that person's devices.
- Unassigned devices use AdGuard's global settings, which Family Net keeps locked to the unassigned rules.
- Pausing adds the person's device IPs to AdGuard's *disallowed clients* list. With the Deco connected, it also adds their MAC addresses to the Deco's block list. The Deco's own units are never blocked.

### Running the tests

The integration tests run a real AdGuard Home. Download a binary from the [AdGuard Home releases page](https://github.com/AdguardTeam/AdGuardHome/releases), then:

```sh
pip install -r requirements-dev.txt
AGH_BIN=/path/to/AdGuardHome pytest
```
