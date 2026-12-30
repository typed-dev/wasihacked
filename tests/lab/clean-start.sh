#!/usr/bin/env bash
nginx
cron
runuser -u deploy -- /home/deploy/.nvm/versions/node/v22/bin/node 100000 &
/usr/local/bin/app 100000 &
sleep 0.5
# Upgrade in place: the running binary is unlinked, a new one takes its path.
cp /bin/sleep /usr/local/bin/app.new && mv /usr/local/bin/app.new /usr/local/bin/app
touch /lab/ready
exec sleep 100000
