//go:build linux

package stress

import (
	"encoding/binary"
	"fmt"
	"log"
	"net"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// On Linux, fake-source injection bypasses libpcap completely and uses a
// TX-only AF_PACKET socket (protocol = 0) with TPACKET_V2 PACKET_TX_RING.
//
// Why this lifts -finet from ~90k TPS to matching/exceeding real-UDP 600k+ TPS:
//  1. protocol = 0 in both socket() and bind() never registers the socket in
//     the kernel's ptype_all tap list — eliminating the O(C^2) skb_clone +
//     tpacket_rcv spinlock contention that per-worker pcap.OpenLive (ETH_P_ALL,
//     promisc) triggers inside dev_queue_xmit_nit.
//  2. Zero CGo transitions and zero copy_from_user: workers patch each frame
//     directly into the mmap'd ring slot and flush an entire batch in one
//     sendto(fd, NULL, 0, MSG_DONTWAIT, ...) syscall.
//  3. PACKET_QDISC_BYPASS is intentionally NOT set so outbound packets stay
//     visible to sender-side tcpdump and work cleanly on bond/VLAN/veth NICs.
//
// If PACKET_TX_RING setup fails (e.g. restricted container), we transparently
// fall back to a protocol=0 AF_PACKET sendmmsg sender, and finally to pcap.

// Compile-time ABI sanity check: tpacket2HdrSize must match Linux's sizeof(struct tpacket2_hdr).
const (
	_ uint = tpacket2HdrSize - unix.SizeofTpacket2Hdr
	_ uint = unix.SizeofTpacket2Hdr - tpacket2HdrSize
)

var fakeTxFallbackOnce sync.Once

func openFakeTx(ifName string, ethProto uint16, maxFrameLen, batchSize int) (fakeTx, error) {
	if tx, err := openTxRing(ifName, ethProto, maxFrameLen, batchSize); err == nil {
		return tx, nil
	} else if sm, smErr := openSendmmsgTx(ifName, ethProto, maxFrameLen, batchSize); smErr == nil {
		fakeTxFallbackOnce.Do(func() {
			log.Printf("fake: PACKET_TX_RING unavailable on %s (%v), falling back to AF_PACKET sendmmsg", ifName, err)
		})
		return sm, nil
	} else {
		fakeTxFallbackOnce.Do(func() {
			log.Printf("fake: AF_PACKET unavailable on %s (tx_ring: %v; sendmmsg: %v), falling back to pcap", ifName, err, smErr)
		})
		return openPcapFakeTx(ifName, maxFrameLen)
	}
}

func htons(v uint16) uint16 {
	var b [2]byte
	binary.BigEndian.PutUint16(b[:], v)
	return binary.NativeEndian.Uint16(b[:])
}

// txRingSender transmits batches of L2 frames via a Linux TPACKET_V2 PACKET_TX_RING.
type txRingSender struct {
	fd            int
	ring          []byte
	frameSize     int
	frameNr       int
	head          int
	queued        int
	kickThreshold int
	rawSll        unix.RawSockaddrLinklayer
}

func openTxRing(ifName string, ethProto uint16, maxFrameLen, batchSize int) (*txRingSender, error) {
	iface, err := net.InterfaceByName(ifName)
	if err != nil {
		return nil, fmt.Errorf("interface %s: %w", ifName, err)
	}

	// protocol=0: TX-only, NEVER registers a ptype_all RX tap.
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, 0)
	if err != nil {
		return nil, fmt.Errorf("socket AF_PACKET: %w", err)
	}

	if err := unix.SetsockoptInt(fd, unix.SOL_PACKET, unix.PACKET_VERSION, unix.TPACKET_V2); err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("PACKET_VERSION TPACKET_V2: %w", err)
	}
	// Discard malformed frames rather than stalling the ring with TP_STATUS_WRONG_FORMAT.
	_ = unix.SetsockoptInt(fd, unix.SOL_PACKET, unix.PACKET_LOSS, 1)

	layout := computeTxRingLayout(maxFrameLen, batchSize, os.Getpagesize())
	req := unix.TpacketReq{
		Block_size: uint32(layout.blockSize),
		Block_nr:   uint32(layout.blockNr),
		Frame_size: uint32(layout.frameSize),
		Frame_nr:   uint32(layout.frameNr),
	}
	if err := unix.SetsockoptTpacketReq(fd, unix.SOL_PACKET, unix.PACKET_TX_RING, &req); err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("PACKET_TX_RING: %w", err)
	}

	// Bind to ifindex with Protocol=0 so __register_prot_hook is not invoked.
	if err := unix.Bind(fd, &unix.SockaddrLinklayer{
		Protocol: 0,
		Ifindex:  iface.Index,
	}); err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("bind %s: %w", ifName, err)
	}

	ring, err := unix.Mmap(fd, 0, layout.totalBytes, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	if err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("mmap tx ring (%d bytes): %w", layout.totalBytes, err)
	}

	return &txRingSender{
		fd:            fd,
		ring:          ring,
		frameSize:     layout.frameSize,
		frameNr:       layout.frameNr,
		kickThreshold: layout.frameNr / 2,
		rawSll: unix.RawSockaddrLinklayer{
			Family:   unix.AF_PACKET,
			Protocol: htons(ethProto),
			Ifindex:  int32(iface.Index),
		},
	}, nil
}

// NextSlot returns the writable Ethernet-frame region of the next ring slot.
// On the common fast path (slot is TP_STATUS_AVAILABLE) this is a single atomic
// load and slice expression with zero copies and zero syscalls.
func (s *txRingSender) NextSlot() ([]byte, error) {
	off := s.head * s.frameSize
	hdr := (*unix.Tpacket2Hdr)(unsafe.Pointer(&s.ring[off]))

	if atomic.LoadUint32(&hdr.Status) != unix.TP_STATUS_AVAILABLE {
		if err := s.waitSlot(hdr); err != nil {
			return nil, err
		}
	}
	return s.ring[off+tpacket2HdrSize : off+s.frameSize], nil
}

func (s *txRingSender) waitSlot(hdr *unix.Tpacket2Hdr) error {
	// If we already have queued slots in the ring, kick them to the kernel first.
	if s.queued > 0 {
		_ = s.kick(false)
	}

	deadline := time.Now().Add(500 * time.Millisecond)
	pfd := []unix.PollFd{{Fd: int32(s.fd), Events: unix.POLLOUT}}
	for spins := 0; ; spins++ {
		st := atomic.LoadUint32(&hdr.Status)
		switch st {
		case unix.TP_STATUS_AVAILABLE:
			return nil
		case unix.TP_STATUS_WRONG_FORMAT:
			atomic.StoreUint32(&hdr.Status, unix.TP_STATUS_AVAILABLE)
			return nil
		case unix.TP_STATUS_SEND_REQUEST:
			_ = s.kick(false)
		}

		if spins < 64 {
			runtime.Gosched()
			continue
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("tx ring slot stalled (status=%#x)", st)
		}
		_, _ = unix.Poll(pfd, 10)
	}
}

// Commit marks the current ring slot ready for kernel transmission and advances
// head. Frame bytes must already be written to the slice returned by NextSlot.
func (s *txRingSender) Commit(n int) error {
	off := s.head * s.frameSize
	hdr := (*unix.Tpacket2Hdr)(unsafe.Pointer(&s.ring[off]))
	hdr.Len = uint32(n)
	// Release store ensures frame bytes and hdr.Len are visible before the
	// kernel observes TP_STATUS_SEND_REQUEST.
	atomic.StoreUint32(&hdr.Status, unix.TP_STATUS_SEND_REQUEST)

	s.head++
	if s.head == s.frameNr {
		s.head = 0
	}
	s.queued++
	if s.queued >= s.kickThreshold {
		return s.kick(false)
	}
	return nil
}

func (s *txRingSender) Flush() error {
	if s.queued == 0 {
		return nil
	}
	return s.kick(false)
}

func (s *txRingSender) kick(blocking bool) error {
	flags := unix.MSG_DONTWAIT
	if blocking {
		flags = 0
	}
	pfd := []unix.PollFd{{Fd: int32(s.fd), Events: unix.POLLOUT}}
	var deadline time.Time

	lastIdx := s.head - 1
	if lastIdx < 0 {
		lastIdx = s.frameNr - 1
	}
	lastHdr := (*unix.Tpacket2Hdr)(unsafe.Pointer(&s.ring[lastIdx*s.frameSize]))

	for spins := 0; ; spins++ {
		_, _, errno := unix.Syscall6(
			unix.SYS_SENDTO,
			uintptr(s.fd),
			0, // NULL buf: tpacket_snd reads directly from the mmap'd TX ring
			0, // 0 len
			uintptr(flags),
			uintptr(unsafe.Pointer(&s.rawSll)),
			uintptr(unix.SizeofSockaddrLinklayer),
		)
		runtime.KeepAlive(&s.rawSll)

		if errno == 0 {
			// tpacket_snd returns len_sum > 0 (errno == 0) even on a partial
			// drain if the qdisc stalled mid-batch; verify the tail slot was
			// actually consumed before declaring the batch flushed.
			if s.queued == 0 || atomic.LoadUint32(&lastHdr.Status) != unix.TP_STATUS_SEND_REQUEST {
				s.queued = 0
				return nil
			}
			// Partial drain: fall through to yield/poll and finish the rest.
			errno = unix.EAGAIN
		}
		if errno == unix.EINTR {
			continue
		}
		if errno == unix.EAGAIN || errno == unix.EWOULDBLOCK || errno == unix.ENOBUFS {
			if deadline.IsZero() {
				deadline = time.Now().Add(fakeSendBudget)
			}
			if spins < 64 {
				runtime.Gosched()
				continue
			}
			if time.Now().After(deadline) {
				return errno
			}
			_, _ = unix.Poll(pfd, 1)
			continue
		}
		return errno
	}
}

func (s *txRingSender) Close() error {
	if s.fd < 0 {
		return nil
	}
	// Drain any uncommitted/unsent batch before releasing the ring; once all
	// frames are submitted, the kernel holds page references until TX completes.
	if s.queued > 0 {
		_ = s.kick(true)
	}
	if s.ring != nil {
		_ = unix.Munmap(s.ring)
		s.ring = nil
	}
	fd := s.fd
	s.fd = -1
	return unix.Close(fd)
}

// mmsghdr matches Linux struct mmsghdr (Go auto-pads trailing alignment to
// match C's sizeof(struct mmsghdr): 64 bytes on 64-bit, 32 bytes on 32-bit).
type mmsghdr struct {
	Hdr unix.Msghdr
	Len uint32
}

// sendmmsgTx is the Linux fallback when PACKET_TX_RING cannot be allocated:
// a protocol=0 AF_PACKET socket (still zero RX tap and zero CGo) with a large
// SO_SNDBUF and pre-allocated sendmmsg batch buffers.
type sendmmsgTx struct {
	fd     int
	stride int
	buf    []byte
	iovs   []unix.Iovec
	msgs   []mmsghdr
	rawSll unix.RawSockaddrLinklayer
	count  int
}

func openSendmmsgTx(ifName string, ethProto uint16, maxFrameLen, batchSize int) (*sendmmsgTx, error) {
	iface, err := net.InterfaceByName(ifName)
	if err != nil {
		return nil, fmt.Errorf("interface %s: %w", ifName, err)
	}
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, 0)
	if err != nil {
		return nil, fmt.Errorf("socket AF_PACKET: %w", err)
	}
	_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_SNDBUF, 32*1024*1024)
	if err := unix.Bind(fd, &unix.SockaddrLinklayer{
		Protocol: 0,
		Ifindex:  iface.Index,
	}); err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("bind %s: %w", ifName, err)
	}

	batchCap := max(64, min(1024, batchSize))
	stride := nextPow2(max(64, maxFrameLen))
	s := &sendmmsgTx{
		fd:     fd,
		stride: stride,
		buf:    make([]byte, batchCap*stride),
		iovs:   make([]unix.Iovec, batchCap),
		msgs:   make([]mmsghdr, batchCap),
		rawSll: unix.RawSockaddrLinklayer{
			Family:   unix.AF_PACKET,
			Protocol: htons(ethProto),
			Ifindex:  int32(iface.Index),
		},
	}
	for i := range batchCap {
		s.iovs[i].Base = &s.buf[i*stride]
		s.msgs[i].Hdr.Name = (*byte)(unsafe.Pointer(&s.rawSll))
		s.msgs[i].Hdr.Namelen = unix.SizeofSockaddrLinklayer
		s.msgs[i].Hdr.Iov = &s.iovs[i]
		s.msgs[i].Hdr.SetIovlen(1)
	}
	return s, nil
}

func (s *sendmmsgTx) NextSlot() ([]byte, error) {
	if s.count >= len(s.msgs) {
		if err := s.Flush(); err != nil {
			return nil, err
		}
	}
	off := s.count * s.stride
	return s.buf[off : off+s.stride], nil
}

func (s *sendmmsgTx) Commit(n int) error {
	s.iovs[s.count].SetLen(n)
	s.count++
	if s.count >= len(s.msgs) {
		return s.Flush()
	}
	return nil
}

func (s *sendmmsgTx) Flush() error {
	if s.count == 0 {
		return nil
	}
	off := 0
	var deadline time.Time
	for spins := 0; off < s.count; spins++ {
		n, _, errno := unix.Syscall6(
			unix.SYS_SENDMMSG,
			uintptr(s.fd),
			uintptr(unsafe.Pointer(&s.msgs[off])),
			uintptr(s.count-off),
			0,
			0,
			0,
		)
		runtime.KeepAlive(s)
		if errno == 0 {
			if n == 0 {
				break
			}
			off += int(n)
			spins = 0
			continue
		}
		if errno == unix.EINTR {
			continue
		}
		if errno == unix.EAGAIN || errno == unix.EWOULDBLOCK || errno == unix.ENOBUFS {
			if spins == 0 {
				deadline = time.Now().Add(fakeSendBudget)
			}
			if spins < 64 {
				runtime.Gosched()
				continue
			}
			if time.Now().After(deadline) {
				s.count = 0
				return errno
			}
			time.Sleep(100 * time.Microsecond)
			continue
		}
		s.count = 0
		return errno
	}
	s.count = 0
	return nil
}

func (s *sendmmsgTx) Close() error {
	if s.fd < 0 {
		return nil
	}
	_ = s.Flush()
	fd := s.fd
	s.fd = -1
	return unix.Close(fd)
}
