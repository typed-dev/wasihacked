#!/usr/bin/env bash
# A busy but honest server: things that look odd and are normal.
set -eu
useradd -m -u 1500 -s /bin/bash deploy
usermod -aG sudo deploy
install -d -m 700 -o deploy -g deploy /home/deploy/.ssh
ssh-keygen -q -t ed25519 -N '' -C 'deploy@laptop' -f /tmp/k
install -m 600 -o deploy -g deploy /tmp/k.pub /home/deploy/.ssh/authorized_keys
rm /tmp/k /tmp/k.pub
echo 'deploy ALL=(ALL) NOPASSWD: /usr/bin/systemctl restart app' >/etc/sudoers.d/deploy

# Tool installed under a dot directory, as nvm does.
install -d /home/deploy/.nvm/versions/node/v22/bin
cp /bin/sleep /home/deploy/.nvm/versions/node/v22/bin/node
cp /bin/sleep /usr/local/bin/app

cat >/etc/systemd/system/app.service <<'U'
[Service]
User=deploy
Environment=APP_DB_PASSWORD=lab-secret-unit
ExecStart=/usr/local/bin/app 100000
[Install]
WantedBy=multi-user.target
U
cat >/etc/cron.d/app <<'C'
# health check and cleanup
*/5 * * * * deploy curl -fsS -m 10 https://hc.example.invalid/ping | sha256sum > /tmp/health.log
10 3 * * * root find /tmp -name 'app-*' -mtime +7 -delete
15 3 * * * root chmod 755 /tmp/app-cache
20 3 * * * deploy pg_dump postgres://app:lab-secret-url@db.internal/app > /home/deploy/dump.sql
C
echo '30 4 * * * rm /tmp/old.log' >/var/spool/cron/crontabs/deploy
chown deploy:crontab /var/spool/cron/crontabs/deploy; chmod 600 /var/spool/cron/crontabs/deploy

mkdir -p /var/www/app
cat >/var/www/app/index.php <<'P'
<?php $id = (int)$_GET['id']; $data = base64_decode($row['blob']); system_status(); echo htmlspecialchars($data);
P

# Ordinary internet noise: failed guesses, one owner typo, key logins.
d=$(date -d '2 days ago' +%Y-%m-%d)
{
  for i in 10 11 12 13 14 15; do
    echo "${d}T03:12:$i.000000+00:00 vps sshd[900]: Failed password for invalid user admin from 198.51.100.9 port 40$i ssh2"
  done
  for i in 1 2 3; do echo "${d}T04:00:0$i.000000+00:00 vps sshd[905]: Invalid user oracle from 198.51.100.$i port 4100"; done
  echo "${d}T08:00:01.000000+00:00 vps sshd[901]: Failed password for deploy from 203.0.113.5 port 50001 ssh2"
  echo "${d}T08:00:09.000000+00:00 vps sshd[901]: Accepted password for deploy from 203.0.113.5 port 50001 ssh2"
  echo "${d}T09:30:00.000000+00:00 vps sshd[902]: Accepted publickey for deploy from 203.0.113.5 port 50002 ssh2: ED25519 SHA256:lab"
} >/var/log/auth.log
