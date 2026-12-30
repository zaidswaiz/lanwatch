#!/bin/sh
cd /opt/lanwatch && exec python3 -m lanwatch -c /etc/lanwatch/config.toml test-alert
