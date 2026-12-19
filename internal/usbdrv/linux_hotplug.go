package usbdrv

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// WatchHotplug streams USB add/remove/change events via NETLINK_KOBJECT_UEVENT with polling fallback.
func (t *LinuxTransport) WatchHotplug(ctx context.Context) (<-chan HotplugEvent, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if t.isClosed() {
		return nil, ErrClosed
	}
	ch := make(chan HotplugEvent, 32)
	if !t.cfg.ForceHotplugPoll {
		if fd, err := openNetlinkUevent(); err == nil {
			go t.runNetlinkLoop(ctx, fd, ch)
			return ch, nil
		}
	}
	prev := t.snapshotSysNames()
	go t.runHotplugPollLoop(ctx, prev, ch)
	return ch, nil
}

func openNetlinkUevent() (int, error) {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_NONBLOCK|syscall.SOCK_CLOEXEC, syscall.NETLINK_KOBJECT_UEVENT)
	if err != nil {
		return -1, err
	}
	sa := &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK, Groups: 1}
	if err := syscall.Bind(fd, sa); err != nil {
		_ = syscall.Close(fd)
		return -1, err
	}
	return fd, nil
}

func (t *LinuxTransport) runNetlinkLoop(ctx context.Context, fd int, ch chan<- HotplugEvent) {
	defer close(ch)
	defer func() { _ = syscall.Close(fd) }()
	buf := make([]byte, 4096)
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for {
		n, _, err := syscall.Recvfrom(fd, buf, 0)
		if err == nil && n > 0 {
			if ev, ok := parseUeventPacket(buf[:n]); ok {
				sendHotplug(ctx, ch, ev)
			}
			continue
		}
		if err != nil && !errors.Is(err, syscall.EAGAIN) && !errors.Is(err, syscall.EWOULDBLOCK) {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

func (t *LinuxTransport) runHotplugPollLoop(ctx context.Context, prev map[string]struct{}, ch chan<- HotplugEvent) {
	defer close(ch)
	tick := time.NewTicker(t.cfg.PollInterval)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			cur := t.snapshotSysNames()
			emitHotplugDiff(ctx, ch, prev, cur)
			prev = cur
		}
	}
}

func (t *LinuxTransport) snapshotSysNames() map[string]struct{} {
	devs, err := t.ScanDevices()
	snap := make(map[string]struct{}, len(devs))
	if err != nil {
		return snap
	}
	for _, d := range devs {
		snap[d.SysName] = struct{}{}
	}
	return snap
}

func emitHotplugDiff(ctx context.Context, ch chan<- HotplugEvent, prev, cur map[string]struct{}) {
	now := time.Now().UTC()
	for name := range cur {
		if _, ok := prev[name]; !ok {
			sendHotplug(ctx, ch, HotplugEvent{
				Timestamp: now, Action: "add", Subsystem: "usb",
				SysName: name, DevPath: "/sys/bus/usb/devices/" + name,
			})
		}
	}
	for name := range prev {
		if _, ok := cur[name]; !ok {
			sendHotplug(ctx, ch, HotplugEvent{
				Timestamp: now, Action: "remove", Subsystem: "usb",
				SysName: name, DevPath: "/sys/bus/usb/devices/" + name,
			})
		}
	}
}

func sendHotplug(ctx context.Context, ch chan<- HotplugEvent, ev HotplugEvent) {
	select {
	case ch <- ev:
	case <-ctx.Done():
	default:
	}
}

func parseUeventPacket(raw []byte) (HotplugEvent, bool) {
	ev := HotplugEvent{Timestamp: time.Now().UTC()}
	for part := range strings.SplitSeq(string(raw), "\x00") {
		k, v, ok := strings.Cut(part, "=")
		if !ok {
			continue
		}
		switch k {
		case "ACTION":
			ev.Action = v
		case "SUBSYSTEM":
			ev.Subsystem = v
		case "DEVPATH":
			ev.DevPath = v
			ev.SysName = filepath.Base(v)
		case "DEVTYPE":
			ev.DevType = v
		}
	}
	if ev.Action == "" || (ev.Subsystem != "usb" && ev.Subsystem != "input" && ev.Subsystem != "block") {
		return HotplugEvent{}, false
	}
	return ev, true
}
