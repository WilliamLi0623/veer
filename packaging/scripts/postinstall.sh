#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0
set -eu

if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
    systemctl daemon-reload || true
fi

if [ -f /etc/veer/veerd.toml ] || [ -f /etc/srv6-lab/agent.toml ]; then
    echo "veer eBPF notice: a TC classifier that is attached stays the old one after an upgrade."
    echo "Re-attach it to get the fixes in it: scripts/ebpf/attach-ebpf.sh <role> /usr/lib/veer"
    echo "(the script is in the source tree of this release, not in the package)."
fi

if [ -f /etc/srv6-lab/agent.toml ] && [ ! -f /etc/veer/veerd.toml ]; then
    echo "veer migration notice: detected legacy /etc/srv6-lab/agent.toml."
    echo "  Legacy file was left untouched and transitional te-agent.service remains available."
    echo "  To migrate: cp /etc/srv6-lab/agent.toml /etc/veer/veerd.toml && chmod 600 /etc/veer/veerd.toml"
    echo "  Then switch units: systemctl disable --now te-agent.service && systemctl enable --now veerd.service"
elif [ ! -f /etc/veer/veerd.toml ]; then
    echo "veer installed. Generate a safe observe-mode starter config with:"
    echo "  sudo veerctl init --out /etc/veer/veerd.toml --netns srv6-lab"
    echo "  sudo veerctl doctor --config /etc/veer/veerd.toml"
    echo "(Full annotated template also available at /etc/veer/veerd.toml.example.)"
fi
