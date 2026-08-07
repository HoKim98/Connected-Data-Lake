#!/usr/bin/env sh

# Make the entrypoint executable
chmod a+x /usr/local/bin/entrypoint.sh

# Register the entrypoint
cat <<EOF >'/etc/systemd/system/entrypoint.service'
[Unit]
Description=Run Custom Entrypoint Script
After=multi-user.target

[Service]
Type=oneshot
ExecStart=/usr/local/bin/entrypoint.sh
ExecStopPost=+/bin/sh -c 'echo "0 0 0 0" > /proc/sys/kernel/printk && exec /sbin/poweroff -f 2>/dev/null'

StandardInput=tty
StandardOutput=tty
StandardError=tty
TTYPath=/dev/console
TTYReset=yes
TTYVHangup=yes

PAMName=login
User=root

[Install]
WantedBy=multi-user.target
EOF

# Enable an entrypoint
ln -sf /etc/systemd/system/entrypoint.service /etc/systemd/system/multi-user.target.wants/entrypoint.service

# Disable getty
rm -f /usr/lib/systemd/system/console-getty.service
rm -f /usr/lib/systemd/system/container-getty@.service
rm -f /usr/lib/systemd/system/getty-static.service
rm -f /usr/lib/systemd/system/serial-getty@.service

rm -rf /etc/systemd/system/getty.target.wants/

# Boot
exec /sbin/init
