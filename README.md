# SSH Auth Logger

A low/zero interaction ssh authentication logging honeypot. Initially developed by [JustinAzoff](https://github.com/JustinAzoff) and reworked in [v2](https://github.com/GAS85/ssh-auth-logger/releases#release-v2.0.0).

[![Dev Build](https://github.com/GAS85/ssh-auth-logger/actions/workflows/docker-dev.yml/badge.svg?branch=dev)](https://github.com/GAS85/ssh-auth-logger/actions/workflows/docker-dev.yml)
[![Test Automation](https://github.com/GAS85/ssh-auth-logger/actions/workflows/go-test.yml/badge.svg)](https://github.com/GAS85/ssh-auth-logger/actions/workflows/go-test.yml)
[![Release Build and Push to Dockerhub](https://github.com/GAS85/ssh-auth-logger/actions/workflows/docker-release.yml/badge.svg)](https://github.com/GAS85/ssh-auth-logger/actions/workflows/docker-release.yml)
[![codecov](https://codecov.io/gh/GAS85/ssh-auth-logger/branch/main/graph/badge.svg)](https://codecov.io/gh/GAS85/ssh-auth-logger)

[![Docker hub](https://img.shields.io/badge/Docker--hub-grey?logo=docker)][docker-hub]
[![Docker Pulls][docker-pulls]][docker-hub]
[![Docker Image Size][docker-size]][docker-hub]

[![GHCR Latest Version](https://ghcr-badge.egpl.dev/gas85/ssh-auth-logger/latest_tag?color=%2344cc11&ignore=latest&label=ghcr+version)](https://github.com/GAS85/ssh-auth-logger/pkgs/container/ssh-auth-logger)
[![GHCR Image size](https://ghcr-badge.egpl.dev/gas85/ssh-auth-logger/size?color=%2344cc11&tag=latest&label=image+size)](https://github.com/GAS85/ssh-auth-logger/pkgs/container/ssh-auth-logger)
[![ghcr pulls](https://img.shields.io/badge/dynamic/json?url=https%3A%2F%2Fghcr-badge.elias.eu.org%2Fapi%2FGAS85%2Fssh-auth-logger%2Fssh-auth-logger&query=downloadCount&label=ghcr+pulls&logo=github)](https://github.com/GAS85/ssh-auth-logger/pkgs/container/ssh-auth-logger)

Donations:
[![Buy me a coffee](https://img.shields.io/badge/Buy_me_a_coffee-grey?logo=buymeacoffee)](https://buymeacoffee.com/georgiy.sitnikov)
[![PayPal](https://img.shields.io/badge/Paypal-grey?logo=paypal)](https://www.paypal.com/paypalme/GeorgiySitnikov)
[![Github Sponsors](https://img.shields.io/badge/Github_sponsors-grey?logo=github)](https://github.com/sponsors/GAS85)

[docker-hub]: https://hub.docker.com/r/gas85/ssh-auth-logger
[docker-pulls]: https://img.shields.io/docker/pulls/gas85/ssh-auth-logger?logo=docker
[docker-size]: https://img.shields.io/docker/image-size/gas85/ssh-auth-logger/latest?logo=docker

> [!NOTE]
> SECURITY & PRIVACY:
>
> This honeypot aim is to collect attacker-supplied credentials. Cleartext passwords and usernames are sensitive data. External reporting may transmit collected data to third parties. Enable cleartext reporting only when explicitly intended. Passwords cleartext logging is enabled by default.

## Interesting features

- Structured logging
- "Random" host keys
- Different profiles - each IP get some different profile with welcome banner, ciphers and keys support
- Force specific profile
- Optional Web UI with separate container
- Abuse reporting to different DBs
- Ports scan detection
- Statistic endpoint
- SSH and Telnet Rate limiting, with default slow network simulation

### Structured logging

ssh-auth-logger logs all authentication attempts as json making it easy to consume in other tools.  No more ugly [openssh log parsing vulnerabilities](http://dcid.me/texts/attacking-log-analysis-tools.html).

### "Random" host keys

ssh-auth-logger uses HMAC to hash the destination IP address and a key in order to generate a consistently "random" key for every responding IP address. This means you can run ssh-auth-logger on a /16 and every ip address will appear with a different host key. Random sshd version reporting as well.

### Web UI

Optional simple web-ui will give you an overview about current state of your honeypot. It evaluates stats endpoint and logs output. Both show you real time data.

[<img src="https://github.com/user-attachments/assets/88fa0b66-d809-4c64-9ffa-0fdc52c5d045" alt="SSH-Auth-logger Web UI" height="500px">](./web-ui/README.md)

Please refer to [Web-UI Documentation](./web-ui/README.md) to enable Web-UI for a ssh-auth-logger.

### Abuse Reporting

Optionally ssh-auth-logger will report IPs to the:

- [AbuseIPDB](https://www.abuseipdb.com). Example: <a href="https://www.abuseipdb.com/user/28854" title="AbuseIPDB is an IP address blacklist for webmasters and sysadmins to report IP addresses engaging in abusive behavior on their networks"><img src="https://www.abuseipdb.com/contributor/28854.svg" alt="AbuseIPDB Contributor Badge" style="width: 150px;"></a>
- [Blocklist.de](https://www.blocklist.de/).
- [Dshield](https://www.dshield.org/).
- [OTX](https://otx.alienvault.com/). Example: [Pulse](https://otx.alienvault.com/pulse/6ac13ae75bd5969edd2d1398).
- [Spamhaus](https://submit.spamhaus.org/dashboard). Example [IP leaderboard](https://submit.spamhaus.org/leaderboards/ip/).

Example of AbuseIPDB report sent:

`SSH authentication brute-force attempt against GAS85/ssh-auth-logger honeypot; usernames=["sysadmin" "winter" "hardy" "esuser" "root" "rr" "jumpuser"]; passwords sha1 prefix=["d033e22a" "7c4a8d09" "44d4965a" "07c536c2" "c539153b" "843cbacc" "1530df65" "d8b93126" "0a27e12d" "c8eb02c9"]`

### Example log entry

<details><summary>This is normally logged on one line</summary>

```json
{"client_version":"SSH-2.0-libssh2_1.4.3","destinationServicename":"sshd","dpt":"2222","dst":"192.168.1.2","duser":"root","level":"info","msg":"Request with password","password":"P@ssword1","product":"ssh-auth-logger","server_version":"SSH-2.0-dropbear_2019.78","server_key_type":"ssh-rsa","spt":"38624","src":"192.168.1.4","time":"2017-11-17T19:16:37-05:00"}
```

Or prettify version:

```json
{
  "client_version": "SSH-2.0-libssh2_1.4.3",
  "destinationServicename": "sshd",
  "dpt": "2222",
  "dst": "192.168.1.2",
  "duser": "root",
  "level": "info",
  "msg": "Request with password",
  "password": "P@ssword1",
  "product": "ssh-auth-logger",
  "server_version": "SSH-2.0-dropbear_2019.78",
  "server_key_type":"ssh-rsa",
  "spt": "38624",
  "src": "192.168.1.4",
  "time": "2017-11-17T19:16:37-05:00"
}
```

</details>

### Example AbuseIPDB Report comment

This is normally reported IP comment:

`SSH authentication brute-force attempt GAS85/ssh-auth-logger honeypot`

If you enable User names reporting, it will be added:

`SSH authentication brute-force attempt GAS85/ssh-auth-logger honeypot; usernames=["flash" "git" "root" "wordpress" "dci" "andong" "mars" "dylan"]`

If you enable Passwords hashes reporting, it will be added:

`SSH authentication brute-force attempt GAS85/ssh-auth-logger honeypot; usernames=["flash" "git" "root" "wordpress" "dci" "andong" "mars" "dylan"]; passwords sha1 prefix=["7110eda4" "b3796004" "39ef9aae" "7c4a8d09" "90d3cf82" "4b9bfe79" "4e7afebc" "34b6ede1" "01b307ac"]`

You can enable plain passwords reporting via `ABUSEIPDB_REPORT_CLEAR_PASSWORD`, but this is **not recommended**, please report hashes instead.

`SSH authentication brute-force attempt GAS85/ssh-auth-logger honeypot; usernames=["flash" "git" "root" "wordpress" "dci" "andong" "mars" "dylan"]; passwords=["123456" "123" "1234" "password" "12345678" "merry" "1234" "root]`

## How to use it

```shell
go install github.com/GAS85/ssh-auth-logger:latest
export SSHD_BIND=:2222
export TELNET_BIND=:2323
~/go/bin/ssh-auth-logger
```

## Note

To bind to port 22,23 directly:

```shell
export SSHD_BIND=:22
export TELNET_BIND=:23
sudo setcap cap_net_bind_service=+ep ~/go/bin/ssh-auth-logger
```

## Docker

### Run with docker

Bind to port `2222` in a host machine.

From the [Docker hub](https://hub.docker.com/r/gas85/ssh-auth-logger):

```shell
docker run -t -i --rm -p 2222:2222 -p 2323:2323 gas85/ssh-auth-logger:latest
```

From the [Github Packages](https://github.com/GAS85/ssh-auth-logger/pkgs/container/ssh-auth-logger):

```shell
docker run -t -i --rm -p 2222:2222 -p 2323:2323 ghcr.io/gas85/ssh-auth-logger:latest
```

Test connections:

```shell
# SSH
ssh user@localhost -p 2222 -o StrictHostKeyChecking=no -o PubkeyAuthentication=no -o UserKnownHostsFile=/dev/null -o NumberOfPasswordPrompts=10
# Telnet
nc localhost 2323
```

### Run with Docker compose

Docker compose example with variables, refer to the [`.env`](.env) file a full list:

```yaml
# Create isolated network
networks:
  isolated_net:
    driver: bridge

services:
  ssh-auth-logger:
    image: gas85/ssh-auth-logger:latest
    container_name: ssh-auth-logger
    environment:
      - TZ=Europe/Berlin  # You can set Time Zone to see logs with your local time
      # Following are default values. Please refer to env file example for all variables
      - SSHD_BIND=:2222   # Port and interface sshd to listen
      - TELNET_BIND=:2323 # Port and interface telnetd to listen
    volumes:
      # Mount log file if needed
      - /var/docker/ssh-auth-logger/log:/var/log
    ports:
     - 2222:2222 # SSH Auth Logger
     - 2323:2323 # SSH Auth Logger Telnet
    networks:
      # Use isolated docker network, so that other containers will be not reachable from it
      - isolated_net
    restart: unless-stopped
    deploy:
      resources:
        limits:
          cpus: '0.50'
          memory: 100M
    logging:
      driver: json-file
      options:
          max-size: 10m
```

Docker compose example with [`.env`](.env) file:

```yaml
# Create isolated network
networks:
  isolated_net:
    driver: bridge

services:
  ssh-auth-logger:
    image: gas85/ssh-auth-logger:latest
    container_name: ssh-auth-logger
    env_file:
      - .env
    volumes:
      # Mount log file if needed
      - /var/docker/ssh-auth-logger/log:/var/log
    ports:
     - 2222:2222 # SSH Auth Logger
     - 2323:2323 # SSH Auth Logger Telnet
    networks:
      # Use isolated docker network, so that other containers will be not reachable from it
      - isolated_net
    restart: unless-stopped
    deploy:
      resources:
        limits:
          cpus: '0.50'
          memory: 100M
    logging:
      driver: json-file
      options:
          max-size: 10m
```

### Abuse Reporting Setup

Currently we do support [AbuseIPDB](https://www.abuseipdb.com/), [OTX](https://otx.alienvault.com/), [Blocklist.de](https://www.blocklist.de/), [Dshield](https://www.dshield.org/) and [Spamhaus](https://submit.spamhaus.org/dashboard) reporting.

If you would like to enable reporting, please add following config.

#### Common Abuse Reporting part

This part is optional, you can skip it and use defaults listed here.

```yaml
      # Abuse Common Setup
      # Optional
      - ABUSE_REPORT_ATTEMPTS=10   # Failures per IP before a report is sent
      - ABUSE_REPORT_INTERVAL=15m  # Cooldown per IP after a report. 15 minutes is a minimum. Please refer to Rate Limit in https://www.abuseipdb.com/api.html
      - ABUSE_CLEANUP_INTERVAL=30m # How often stale IP state is purged
      - ABUSE_STATE_EXPIRY=2h      # Interval when we will forget about IP's login attempts prior to report it
```

#### AbuseIPDB Reporting part

For Optional values please refer to the [`.env`](.env) File.

```yaml
      # AbuseIPDB Part

      - ABUSEIPDB_ENABLED=false   # Enable Abuse IP DB reporting
      - ABUSEIPDB_API_KEY=someKey # Your Abuse IP DB API Key. Get one after registration: https://www.abuseipdb.com/account/api/keys

      # For Optional values please refer to the .env file
```

#### Blocklist Reporting part

For Optional values please refer to the [`.env`](.env) File.

```yaml
      - BLOCKLIST_ENABLED=false # Enable Blocklist reporting.
      - BLOCKLIST_SERVER=1234   # Your server ID or e-mail. Get one after registration: https://www.blocklist.de/en/profile/server.html
      - BLOCKLIST_API_KEY=none  # Your API Key. Get one after registration: https://www.blocklist.de/en/profile/server.html

      # For Optional values please refer to the .env file
```

#### DShield Reporting part

For Optional values please refer to the [`.env`](.env) File.

```yaml
      - DSHIELD_ENABLED=false     # Enable DShield reporting
      - DSHIELD_USERID=123456789  # User ID, get it after registration: https://www.dshield.org/myaccount.html
      - DSHIELD_API_KEY=someKey   # Your API Key. Get one after registration: https://www.dshield.org/myaccount.html

      # For Optional values please refer to the .env file
```

#### OTX Reporting part

For Optional values please refer to the [`.env`](.env) File.

```yaml
      - OTX_ENABLED=false     # Enable OTX reporting
      - OTX_API_KEY=someKey   # Your API Key. Get one after registration: https://otx.alienvault.com/settings
      - OTX_PULSE_ID=pulse ID # The pulse ID is logged on creation.
                              # Set OTX_PULSE_ID to keep appending to it after a restart.
                              # Without it, each restart creates a new pulse.

      # For Optional values please refer to the .env file
```

#### Spamhaus Reporting part

For Optional values please refer to the [`.env`](.env) File.

```yaml
      - SPAMHAUS_ENABLED=false     # Enable Spamhaus reporting
      - SPAMHAUS_API_KEY=someKey   # Your API Key. Get one after registration: hhttps://auth.spamhaus.org/account/
      
      # For Optional values please refer to the .env file
```

### Statistics endpoint

There is an `/stats` endpoint that can return you data in real time.

<details><summary>Example:</summary>

```json
{
  "product": "ssh-auth-logger",
  "startedAt": "2026-10-20T09:02:25Z",
  "uptime": "3m47s",
  "uptimeSeconds": 226,
  "connections": 2,
  "sshConnections": 2,
  "telnetConnections": 0,
  "droppedConnections": 0,
  "openConnections": 1,
  "openSshConnections": 1,
  "openTelnetConnections": 0,
  "passwordAttempts": 11,
  "sshPasswordAttempts": 11,
  "telnetPasswordAttempts": 0,
  "sshKeyAttempts": 0,
  "probeAttempts": 0,
  "sshProbeAttempts": 0,
  "telnetProbeAttempts": 0,
  "reportsTriggered": 1,
  "reportsSent": 5,
  "reportsByBackend": {
    "AbuseIPDB": 1,
    "DShield": 1,
    "OTX": 1,
    "Spamhaus": 1,
    "blocklist.de": 1
  }
}
```

</details>

It is disabled per default, to enable it you have to set `STATS_BIND`, e.g. to `STATS_BIND=127.0.0.1:8080`, this will expose stats on a localhost port `8080`. Only `GET` and `HEAD` are accepted. Bind it to localhost or a private interface and put TLS and a firewall in front if it must be reachable. The endpoint itself is plain HTTP.

You can add authorization token via `STATS_TOKEN`, in this case caller must set header `Authorization: Bearer <token>`

## Build local

Fork this project and then execute:

```shell
go install .
```

### Test local

To test this project you can run:

```shell
go test ./... -v
```

## fail2ban configuration ![Fail2ban icon](https://avatars.githubusercontent.com/u/1087378?s=30&v=4)

### Block logging attempts

To configure [fail2ban](https://github.com/fail2ban/fail2ban) you have to create a filter:

```shell
sudo nano /etc/fail2ban/filter.d/ssh-auth-logger.local
```

with following content:

```shell
[Definition]
_daemon = ssh-auth-logger

# Match JSON log line with a "time", "msg" fields and a "src" IP
failregex = ^.*"msg":"Request with (password|key)".*"src":"<HOST>".*$
            ^.*"msg":"Telnet login attempt".*"src":"<HOST>".*$

datepattern = %%Y-%%m-%%dT%%H:%%M:%%S(?:Z|%%z)

ignoreregex =
```

The you have to update your `jail.local`:

```shell
sudo nano /etc/fail2ban/jail.local
```

with following config:

```shell
[ssh-auth-honeypot]
enabled = true
filter = ssh-auth-logger
action = iptables-allports
         # Additionally you can setup abuseipdb reporting as per https://github.com/fail2ban/fail2ban/blob/master/config/action.d/abuseipdb.conf
         # Or direct with ssh-auth-logger
         #abuseipdb[abuseipdb_category="18,22"]
# Docker mount log to the localsystem
logpath = /var/docker/ssh-auth-logger/log/ssh-auth-logger.log
# maxretry should be equal or more than in a SSHD_MAX_AUTH_TRIES
# Personally I will add more room and increase it to 3x-5x of max retries
maxretry = 12
# For very slow attacker that tries 3 passwords per day
findtime = 1d
# Ban time can be anything you like
bantime = 1d
```

After that you have to reload your fail2ban with command:

```shell
sudo fail2ban-client reload
```

### Block aggressive port ping

The same approach as above, but with different filter:

```shell
[Definition]
_daemon = ssh-auth-logger

# Match JSON log line with a "time", "msg" fields and a "src" IP
failregex = ^.*"msg":"(SSH|Telnet) connection".*"src":"<HOST>".*$

datepattern = %%Y-%%m-%%dT%%H:%%M:%%S(?:Z|%%z)

ignoreregex =
```

Set `maxretry` for this filter around 1,5 - 2 bigger than for a [Block logging attempts `maxretry`](#block-logging-attempts).

### Block Port scan

The same approach as above, but with different filter:

```shell
[Definition]
_daemon = ssh-auth-logger

# Match JSON log line with a "time", "msg" fields and a "src" IP
failregex = ^.*"msg":"Port scan detected - .*".*"src":"<HOST>".*$

datepattern = %%Y-%%m-%%dT%%H:%%M:%%S(?:Z|%%z)

ignoreregex =
```

Set `maxretry` for this filter 1 or 2. 1 HTTP/HTTPS or empty Credentials hit will cause ban.

## Cacti integration ![Cacti icon](https://avatars.githubusercontent.com/u/5142645?s=30&v=4)

For cacti integration you can use 2 approaches.

![Cacti Graph](https://github.com/user-attachments/assets/89fad4c6-5c8b-4653-a1fe-a4d1e6b092fc)

### Use stats endpoint

This is the easiest way to get data into cacti. You have to enable stats endpoint via `STATS_BIND=:8080` and expose it from the container. Then you can call it with `curl`:

```bash
curl http://localhost:8080 | jq -r 'to_entries | map(select(.value | type == "number") | "\(.key):\(.value)") | join(" ")'
```

Output example:

```plain
uptimeSeconds:226 connections:2 sshConnections:2 telnetConnections:0 droppedConnections:0 openConnections:1 openSshConnections:1 openTelnetConnections:0 passwordAttempts:11 sshPasswordAttempts:11 telnetPasswordAttempts:0 sshKeyAttempts:0 reportsTriggered:1 reportsSent:5
```

### Parse logs file

You can parse logs file with following script `ssh-auth.logger.cacti.sh`:

<details><summary><code>ssh-auth.logger.cacti.sh</code></summary>

```bash
#!/bin/bash

# By Georgiy Sitnikov https://github.com/GAS85
# License: MIT

# Configuration
LOG_FILE="/var/docker/ssh-auth-logger/log/ssh-auth-logger.log"

# How long shall we check back. Usual polling interval is 5 minutes
LOOKBACK_MINUTES="${LOOKBACK_MINUTES:-5}"

## END Configuration

# Calculate cutoff timestamp (minute precision)
LOOKBACK_TIME=$(date -u -d "$LOOKBACK_MINUTES minutes ago" +"%Y-%m-%dT%H:%M")

jq -s -r --arg lookback "$LOOKBACK_TIME" '
map(select(.time[0:16] >= $lookback))
|
{
  sshConnections: (
    map(select(.msg == "SSH connection"))
    | length
  ),
  telnetConnections: (
    map(select(.msg == "Telnet connection"))
    | length
  ),
  sshPasswordAttempts: (
    map(select(.msg == "Request with password"))
    | length
  ),
  sshKeyAttempts: (
    map(select(.msg == "Request with key"))
    | length
  ),
  telnetPasswordAttempts: (
    map(select(.msg == "Telnet login attempt"))
    | length
  ),
  droppedConnections: (
    map(select(.msg == "Connection dropped (simulated network issue)"))
    | length
  )
}
|
to_entries[]
|
"\(.key):\(.value)" ' "$LOG_FILE" | tr '\n' ' '

exit 0
```

</details>

- As advantage you do not need to enable and expose stats endpoint.
- As disadvantage - it is more complicated and CPU consuming.

## Dozzle alerting integration

Per default connections and password guessing from private IP ranges will case log level `warning` and `error` messages, unless you set `LOG_PRIVATE_IPS_AS_USUAL=true`. It is very important to know immediately that you can be attacked from inside of the network now.

![Logs example with private IP ranges](https://github.com/user-attachments/assets/b87c2131-0ee0-4bc1-846f-161bce41cc1f)

To setup Alerting in dozzle, please create a new Alert with following settings:

1. Alert type - Log Alert.
2. Containers - `name contains "ssh-auth-logger"` or whatever name you choice for the service.
3. Log condition:
```shell
(level == "error" && message.msg matches "Request with (password|key)|Telnet login attempt") || (level == "warn" && message.msg matches "(SSH|Telnet) connection")
```
4. Setup your [destination](https://dozzle.dev/guide/alerts-and-webhooks#setting-up-a-destination) and Alert name.
5. Save it.

### Dozzle Alert example

![Dozzle Alert example](https://github.com/user-attachments/assets/fc36d27b-1052-4f5c-9359-b4c2e60da038)

Now if you keep `LOG_PRIVATE_IPS_AS_USUAL=false` in case connections or password guessing attempts from IP address in private network you will get an alert notification.
