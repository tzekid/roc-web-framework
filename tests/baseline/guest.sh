#!/bin/sh
set -eu
mkdir -p .build
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOAMD64=v1 go build -o /tmp/roc-baseline-verify tests/baseline/main.go
docker run --rm -v "$PWD:/source:ro" -v "$RUNNER_TEMP:/out" -v /tmp/roc-baseline-verify:/verify:ro alpine:3.22 sh -ec '
  apk add --no-cache linux-virt busybox-static cpio
  mkdir -p /ramfs/bin /ramfs/proc /ramfs/sys /ramfs/dev /ramfs/tmp
  mknod -m 600 /ramfs/dev/console c 5 1
  mknod -m 666 /ramfs/dev/null c 1 3
  cp /bin/busybox.static /ramfs/bin/busybox
  cp /source/tests/baseline/init /ramfs/init
  cp /source/.build/hello-static /ramfs/app
  cp /verify /ramfs/verify
  chmod +x /ramfs/init /ramfs/verify /ramfs/app
  cp /boot/vmlinuz-virt /out/roc-guest-kernel
  cd /ramfs
  find . -print0 | cpio --null -o -H newc | gzip > /out/roc-guest-initrd.gz
'
sudo apt-get update -qq
sudo apt-get install -y --no-install-recommends qemu-system-x86
timeout 240 qemu-system-x86_64 -accel tcg -cpu qemu64 -smp 2 -m 384M -nographic -no-reboot -nic none \
 -kernel "$RUNNER_TEMP/roc-guest-kernel" -initrd "$RUNNER_TEMP/roc-guest-initrd.gz" -append 'console=ttyS0 panic=1 quiet' > "$RUNNER_TEMP/roc-guest.log" 2>&1 || true
cat "$RUNNER_TEMP/roc-guest.log"
grep -q '^ROC_BASELINE_PASS' "$RUNNER_TEMP/roc-guest.log"
