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

[![SSH-Auth-logger Web UI](https://github.com/user-attachments/assets/c5d5af6c-7d26-4442-b484-20568e42d7c6)](./web-ui/README.md)

Please refer to [Web-UI Documentation](./web-ui/README.md) to enable Web-UI for a ssh-auth-logger.

### Abuse Reporting

Optionally ssh-auth-logger will report IPs to the:

- [AbuseIPDB](https://www.abuseipdb.com). Example: <a href="https://www.abuseipdb.com/user/28854" title="AbuseIPDB is an IP address blacklist for webmasters and sysadmins to report IP addresses engaging in abusive behavior on their networks">
  <img src="https://www.abuseipdb.com/contributor/28854.svg" alt="AbuseIPDB Contributor Badge" style="width: 150px;"></a>
- [Blocklist.de](https://www.blocklist.de/).
- [Dshield](https://www.dshield.org/).
- [OTX](https://otx.alienvault.com/). Example: [Pulse](https://otx.alienvault.com/pulse/6ac13ae75bd5969edd2d1398).
- [Spamhouse](https://submit.spamhaus.org/dashboard). Example [IP leaderboard](https://submit.spamhaus.org/leaderboards/ip/).

Example of AbuseIPDB report sent:

`SSH authentication brute-force attempt against GAS85/ssh-auth-logger honeypot; usernames=["sysadmin" "winter" "hardy" "esuser" "root" "rr" "jumpuser"]; passwords sha1 prefix=["d033e22a" "7c4a8d09" "44d4965a" "07c536c2" "c539153b" "843cbacc" "1530df65" "d8b93126" "0a27e12d" "c8eb02c9"]`

### Example log entry

This is normally logged on one line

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

### Example AbuseIPDB Report comment

This is normally reported IP comment:

`SSH authentication brute-force attempt GAS85/ssh-auth-logger honeypot`

If you enable User names reporting, it will be add:

`SSH authentication brute-force attempt GAS85/ssh-auth-logger honeypot; usernames=["flash" "git" "root" "wordpress" "dci" "andong" "mars" "dylan"]`

If you enable Passwords hashes reporting, it will be add:

`SSH authentication brute-force attempt GAS85/ssh-auth-logger honeypot; usernames=["flash" "git" "root" "wordpress" "dci" "andong" "mars" "dylan"]; passwords sha1 prefix=["7110eda4" "b3796004" "39ef9aae" "7c4a8d09" "90d3cf82" "4b9bfe79" "4e7afebc" "34b6ede1" "01b307ac"]`

You can enable plain passwords reporting via `ABUSEIPDB_REPORT_CLEAR_PASSWORD`, but this is **not recommended**, please report hashes instead.

`SSH authentication brute-force attempt GAS85/ssh-auth-logger honeypot; usernames=["flash" "git" "root" "wordpress" "dci" "andong" "mars" "dylan"]; passwords=["123456" "123" "1234" "password" "12345678" "merry" "1234" "root]`

## How to use it

```shell
go install github.com/GAS85/ssh-auth-logger:latest
export SSHD_BIND=:2222
~/go/bin/ssh-auth-logger
```

## Note

To bind to port 22 directly:

```shell
export SSHD_BIND=:22
sudo setcap cap_net_bind_service=+ep ~/go/bin/ssh-auth-logger
```

## Docker

### Run with docker

Bind to port `2222` in a host machine.

From the [Docker hub](https://hub.docker.com/r/gas85/ssh-auth-logger):

```shell
docker run -t -i --rm -p 2222:2222 gas85/ssh-auth-logger:latest
```

From the [Github Packages](https://github.com/GAS85/ssh-auth-logger/pkgs/container/ssh-auth-logger):

```shell
docker run -t -i --rm -p 2222:2222 ghcr.io/gas85/ssh-auth-logger:latest
```

Test connections:

```shell
ssh user@localhost -p 2222 -o StrictHostKeyChecking=no -o PubkeyAuthentication=no -o UserKnownHostsFile=/dev/null -o NumberOfPasswordPrompts=10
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

      # Following are default values

      #- LOG_TO=consol                              # You can set to "console" (the default), "file" or "both".
      #- LOG_FILE_PATH=/var/log/ssh-auth-logger.log # Specify log file path inside of container
      #- LOG_FILTER=""                              # Comma-separated list of allowed fields. 'msg', 'level' and 'time' can't be removed. Following combinations are possible: "duser,src,spt,dst,dpt,client_version,server_version,password,keytype,fingerprint,server_key_type,destinationServicename,product,countryCode,abuseConfidenceScore,totalReports"

      # SSHD Part

      #- SSHD_RATE=450                         # bytes per second, emulate very slow connection
      #- SSHD_BIND=:2222                       # Port and interface sshd to listen
      #- SSHD_KEY_KEY=this-is-a-random-secret  # It's a secret key that is used to generate a deterministic hash value for a given host IP address. Random will be used if not set
      #- SSHD_MAX_AUTH_TRIES=6                 # The minimum number of authentication attempts allowed
      #- SSHD_RSA_BITS=3072                    # If you use 'rsa' you can also set RSA key size, 2048, 3072, 4096 (very rare)
      #- SSHD_PROFILE_SCOPE=host               # Can be 'remote_ip' (each remote IP gets its own profile, simulating per-attacker behavior.), or anything else for 'host' (the same local host always gets the same profile, e.g. binding to 0.0.0.0:22 will always select the same Profile).
      #- SSHD_SEND_BANNER=false                # Send SSH Login Banner before Password prompt
      #- SSHD_LOG_CLEAR_PASSWORD=true          # Log Passwords as clear text or Base64 coded
      #- FORCE_SSH_PROFILE=dropbear            # Force profile to use, please refer to "serverProfiles.Name" in main.go. Possible values: alpine, almalinux-9, centos-7, debian-10, debian-11, dropbear, ubuntu-24.04, ubuntu-20.04. THERE IS NO DEFAULT VALUE FOR IT, it is not set --> all Profiles are used.
      #- SSHD_HOST_KEY_CACHE_TTL="24h"         # Host key cache TTL to reduce CPU load by key generation from the same host. Default 24h.
      #- SSHD_HOST_KEY_CACHE_CLEANUP="1h"      # Cache cleanup interval. Default 1h.

      # Telnet Part

      #- TELNET_BIND=:2323              # Port and interface telnetd to listen
      #- TELNET_LOG_CLEAR_PASSWORD=true # Log Passwords as clear text or Base64 coded
      #- TELNET_RATE=100                # bytes per second, emulate very slow connection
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
    # Health check is build in, so you do not needed it. Use only if you will set different test or parameters.
    # healthcheck:
       # Will test if port application is up AND log file was not vanished by host machine log rotate
    #   test: nc -zv localhost:$$SSHD_BIND && test -s /var/log/ssh-auth-logger.log || exit 1
    #   interval: 5m00s
    #   timeout: 5s
    #   retries: 2
    #   start_period: 5s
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
    # Health check is build in, so you do not needed it. Use only if you will set different test or parameters.
    # healthcheck:
       # Will test if port application is up AND log file was not vanished by host machine log rotate
    #   test: nc -zv localhost$$SSHD_BIND && test -s /var/log/ssh-auth-logger.log || exit 1
    #   interval: 5m00s
    #   timeout: 5s
    #   retries: 2
    #   start_period: 5s
    logging:
      driver: json-file
      options:
          max-size: 10m
```

### Abuse Reporting Setup

Currently we do support [AbuseIPDB](https://www.abuseipdb.com/), [OTX](https://otx.alienvault.com/), [Blocklist.de](https://www.blocklist.de/) and [Dshield](https://www.dshield.org/) reporting.

It you would like to enable reporting, please add following config.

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

```yaml
      # AbuseIPDB Part

      - ABUSEIPDB_ENABLED=false   # Enable Abuse IP DB reporting
      - ABUSEIPDB_API_KEY=someKey # Your Abuse IP DB API Key. Get one after registration: https://www.abuseipdb.com/account/api/keys

      # Optional values
      - ABUSEIPDB_SSH_CATEGORIES=18,22        # SSH Report categories, please refer to https://www.abuseipdb.com/categories
      - ABUSEIPDB_TELNET_CATEGORIES=14,18,23  # Telnet Report categories, please refer to https://www.abuseipdb.com/categories
      - ABUSEIPDB_REPORT_CLEAR_USERNAME=false # Report User names to AbuseIPDB in a clear text
      - ABUSEIPDB_REPORT_HASHED_PASSWORD=true # Report hashed Passwords to AbuseIPDB
      - ABUSEIPDB_REPORT_CLEAR_PASSWORD=false # Report Passwords to AbuseIPDB in a clear text. It is strongly recommended to use ABUSEIPDB_REPORT_HASHED_PASSWORD instead. Works only when report of hashed password is disabled
      - ABUSEIPDB_IP_CHECK=false              # Enable IP Reputation check and show it in logs in future connection attempt.
```

#### Blocklist Reporting part

```yaml
      # Blocklist Part

      - BLOCKLIST_ENABLED=false # Enable Blocklist reporting.
      - BLOCKLIST_SERVER=none   # Your server ID or e-mail. Get one after registration: https://www.blocklist.de/en/profile/server.html
      - BLOCKLIST_API_KEY=none  # Your API Key. Get one after registration: https://www.blocklist.de/en/profile/server.html

      # Optional values
      - BLOCKLIST_SSH_SERVICE=ssh-auth            # Service tag for SSH. See Complete list of service names: https://www.blocklist.de/en/download.html#services
      - BLOCKLIST_TELNET_SERVICE=bruteforcelogin  # Service tag for telnet. If empty, so Telnet is not reported.
                                                  # Block list has no service name for a telnet, you can use different one from SSH, just to separate it, or the same one.
      - BLOCKLIST_REPORT_CLEAR_USERNAME=true      # Report User names to Blocklist in a clear text
      - BLOCKLIST_REPORT_HASHED_PASSWORD=true     # Report hashed Passwords to Blocklist
      - BLOCKLIST_REPORT_CLEAR_PASSWORD=false     # Report Passwords to Blocklist in a clear text. It is strongly recommended to use BLOCKLIST_REPORT_HASHED_PASSWORD instead. Works only when report of hashed password is disabled.
```

#### DShield Reporting part

```yaml
      # DShield Part

      - DSHIELD_ENABLED=false     # Enable DShield reporting
      - DSHIELD_USERID=123456789  # User ID, get it after registration: https://www.dshield.org/myaccount.html
      - DSHIELD_API_KEY=someKey   # Your API Key. Get one after registration: https://www.dshield.org/myaccount.html

      # Optional values
      - DSHIELD_BATCH_SIZE=50                # Report queues the collected attempts and submits the batch once
      - DSHIELD_BATCH_INTERVAL=10m           # Makes sure queued entries do not wait indefinitely for the batch to fill up.
      - DSHIELD_DEBUG=false                  # Use debug API instead of Production
      - DSHIELD_REPORT_CLEAR_USERNAME=true   # Report User names to DShield in a clear text
      - DSHIELD_REPORT_CLEAR_PASSWORD=true   # Report clear Passwords to DShield. DShield statistics are built from usernames / passwords, so unlike AbuseIPDB (public per-IP comments) clear credentials are on by default.
      - DSHIELD_REPORT_HASHED_PASSWORD=false # Report hashed Passwords to DShield.
```

#### OTX Reporting part

```yaml
      # OTX Part

      - OTX_ENABLED=false     # Enable OTX reporting
      - OTX_API_KEY=someKey   # Your API Key. Get one after registration: https://otx.alienvault.com/settings
      - OTX_PULSE_ID=pulse ID # The pulse ID is logged on creation.
                              # Set OTX_PULSE_ID to keep appending to it after a restart.
                              # Without it, each restart creates a new pulse.
      - OTX_PULSE_NAME="GAS85/ssh-auth-logger honeypot SSH/Telnet brute-force sources"

      # Optional values
      - OTX_BATCH_SIZE=50                                     # Report queues the collected attempts and submits the batch once
      - OTX_MAX_INDICATORS=14900                              # OTX claims to refuse pulses with more than 15000 indicators. A new pulse is started when OTX_MAX_INDICATORS is reached. There is no API documentation update provided, support requests not answered, currently automatic detection is a guess in an alpha version support.
      - OTX_BATCH_INTERVAL=1h                                 # Makes sure queued entries do not wait indefinitely for the batch to fill up.
      - OTX_TLP=white                                         # Accepts white, green, amber or red. Red more about in: https://www.cisa.gov/news-events/news/traffic-light-protocol-tlp-definitions-and-usage
      - OTX_PUBLIC=true                                       # OTX_TLP set to amber and red need "false"
      - OTX_TAGS="honeypot,ssh,telnet,brute-force,bruteforce" # Tags as comma separated list
      - OTX_INDICATOR_ROLE=bruteforce                         # Role name. An unknown role could make OTX reject every batch.
      - OTX_REPORT_CLEAR_USERNAME=false                       # Report User names to OTX in a clear text
      - OTX_REPORT_HASHED_PASSWORD=false                      # Report hashed Passwords to OTX
      - OTX_REPORT_CLEAR_PASSWORD=false                       # Report Passwords to OTX in a clear text.
      # It is strongly recommended to use OTX_REPORT_HASHED_PASSWORD instead.
      # Works only when report of hashed password is disabled and TLP is set to "red"
```

#### Spamhaus Reporting part

```yaml
      # Spamhaus Part

      - SPAMHAUS_ENABLED=false     # Enable Spamhaus reporting
      - SPAMHAUS_API_KEY=someKey   # Your API Key. Get one after registration: hhttps://auth.spamhaus.org/account/
      - SPAMHAUS_THREAT_TYPE=attack # Please refer to https://submit.spamhaus.org/api/#threats-types
```

### Statistics endpoint

There is an `/stats` endpoint that can return you data in real time. Example:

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

```bash
#!/bin/bash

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

- As advantage you do not need to enable and expose stats endpoint.
- As disadvantage - it is more complicated and CPU consuming.

## Dozzle alerting integration

Per default connections and password guessing from private IP ranges will case log level `warning` and `error` messages, unless you set `LOG_PRIVATE_IPS_AS_USUAL=true`. It is very important to know immediatly that you can be attacked from inside of the network now.

![Logs example with private IP ranges](https://github.com/user-attachments/assets/b87c2131-0ee0-4bc1-846f-161bce41cc1f)

To setup Alerting in dozzle, please create a new Alert with following settings:

1. Alert type - Log Alert.
2. Containers - `name contains "ssh-auth-logger"` or whatever name you choise for the service.
3. Log condition - `level == "error" || level == "warn"`.
4. Setup your [destination](https://dozzle.dev/guide/alerts-and-webhooks#setting-up-a-destination) and Alert name.
5. Save it.

> [!NOTE]
> You will also recieve notification on connections error to 3rd party services, e.g. IP reputation check by abuseipdp.

### Dozzle Alert example

![Dozzle Alet example](https://github.com/user-attachments/assets/c123fac6-edd2-4026-84c6-bf5d53089d4b)

Now if you keep `LOG_PRIVATE_IPS_AS_USUAL=false` in case connections or password guessing attempts from IP address in private network you will get an alert notification.
