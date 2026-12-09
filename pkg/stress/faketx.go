package stress

import (
	"fmt"
	"runtime"

	"github.com/gopacket/gopacket/pcap"
)

// fakeWorkerCount caps fake-TX workers (and AF_PACKET sockets) to GOMAXPROCS.
// Each Linux AF_PACKET PACKET_TX_RING pins >=512KB of kernel memory and triggers
// a synchronize_net() RCU grace period (~10-15ms) on close; opening e.g. 1024
// rings on 10 cores wastes >500MB RAM and stalls process teardown for 10+ seconds
// when the kernel closes all fds serially on exit. Total queries are split evenly
// across the capped workers so Expected is unchanged.
func fakeWorkerCount(concurrency int) int {
	return min(concurrency, max(1, runtime.GOMAXPROCS(0)))
}

// workerQuota splits total queries evenly across nWorkers, giving the first
// (total % nWorkers) workers one extra query so the sum equals total exactly.
func workerQuota(total int64, nWorkers, workerID int) int64 {
	base := total / int64(nWorkers)
	if int64(workerID) < total%int64(nWorkers) {
		base++
	}
	return base
}

// fakeTx is a per-worker L2 Ethernet frame transmitter for fake-source modes
// (-finet in -m dns and -m tcpfake). Workers acquire a writable buffer directly
// from NextSlot (which on Linux PACKET_TX_RING points straight into the mmap'd
// kernel ring — zero extra copy), patch the frame in place, call Commit with
// the frame length, and Flush once per rate-limiter batch.
type fakeTx interface {
	NextSlot() ([]byte, error)
	Commit(n int) error
	Flush() error
	Close() error
}

// Linux TPACKET_V2 TX ring ABI constants (from <linux/if_packet.h>). Defined
// here so ring layout calculations can be unit-tested on any OS.
const (
	tpacketAlignment = 16
	// tpacket2HdrSize is TPACKET_ALIGN(sizeof(struct tpacket2_hdr)) = 32 bytes.
	// In PACKET_TX_RING, kernel tpacket_fill_skb reads Ethernet frame bytes
	// starting at slot + (TPACKET2_HDRLEN - sizeof(struct sockaddr_ll)) = slot + 32.
	tpacket2HdrSize = 32
	// tpacket2HdrLen is TPACKET2_HDRLEN = TPACKET_ALIGN(32) + sizeof(sockaddr_ll)(20) = 52.
	// tpacket_fill_skb enforces tp_len <= tp_frame_size - TPACKET2_HDRLEN.
	tpacket2HdrLen = 52
)

// txRingLayout holds validated PACKET_TX_RING geometry for TPACKET_V2.
type txRingLayout struct {
	blockSize  int
	blockNr    int
	frameSize  int
	frameNr    int
	totalBytes int
}

// computeTxRingLayout calculates valid TPACKET_V2 PACKET_TX_RING dimensions for
// frames up to maxFrameLen bytes and batches up to batchSize frames. Every
// invariant checked by Linux packet_set_ring() holds for all inputs:
//   - frameSize is a power of 2 >= 256 (multiple of TPACKET_ALIGNMENT=16) and
//     frameSize - TPACKET2_HDRLEN >= maxFrameLen;
//   - blockSize is a power-of-2 multiple of pageSize and >= frameSize;
//   - frameNr == blockNr * (blockSize / frameSize) and holds at least 8 batches
//     (minimum 2048 frames) so the NIC drains asynchronously without stalling.
func computeTxRingLayout(maxFrameLen, batchSize, pageSize int) txRingLayout {
	if pageSize <= 0 {
		pageSize = 4096
	}
	if maxFrameLen < 60 {
		maxFrameLen = 60
	}
	if batchSize < 1 {
		batchSize = 1
	}

	frameSize := nextPow2(max(256, tpacket2HdrLen+maxFrameLen))
	blockSize := nextPow2(max(65536, max(pageSize, frameSize)))
	framesPerBlock := blockSize / frameSize

	wantFrames := max(2048, batchSize*8)
	blockNr := max(4, (wantFrames+framesPerBlock-1)/framesPerBlock)
	frameNr := blockNr * framesPerBlock

	return txRingLayout{
		blockSize:  blockSize,
		blockNr:    blockNr,
		frameSize:  frameSize,
		frameNr:    frameNr,
		totalBytes: blockSize * blockNr,
	}
}

func nextPow2(n int) int {
	p := 1
	for p < n {
		p <<= 1
	}
	return p
}

// bpfDropAll is a single classic-BPF instruction (BPF_RET | BPF_K, 0) that
// discards every captured packet immediately. Fake-source pcap handles are
// strictly TX-only, so rejecting all RX/looped packets avoids kernel copy and
// ring-drop overhead on non-Linux platforms (and the Linux pcap fallback).
var bpfDropAll = []pcap.BPFInstruction{{Code: 0x06, K: 0}}

// pcapFakeTx is the cross-platform fallback fakeTx backed by libpcap. It opens
// the interface non-promiscuously with a tiny snaplen and installs bpfDropAll
// so the OS doesn't clone outbound frames into unused capture buffers.
type pcapFakeTx struct {
	handle  *pcap.Handle
	scratch []byte
}

func openPcapFakeTx(ifName string, maxFrameLen int) (*pcapFakeTx, error) {
	handle, err := pcap.OpenLive(ifName, 64, false, pcap.BlockForever)
	if err != nil {
		return nil, fmt.Errorf("pcap open %s: %w", ifName, err)
	}
	_ = handle.SetBPFInstructionFilter(bpfDropAll) // best-effort; drop all RX capture
	return &pcapFakeTx{
		handle:  handle,
		scratch: make([]byte, maxFrameLen),
	}, nil
}

func (p *pcapFakeTx) NextSlot() ([]byte, error) {
	return p.scratch, nil
}

func (p *pcapFakeTx) Commit(n int) error {
	return sendFakeFrame(p.handle, p.scratch[:n])
}

func (p *pcapFakeTx) Flush() error {
	return nil
}

func (p *pcapFakeTx) Close() error {
	if p.handle != nil {
		p.handle.Close()
		p.handle = nil
	}
	return nil
}
