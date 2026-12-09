package stress

import "testing"

// TestComputeTxRingLayout checks that the TPACKET_V2 PACKET_TX_RING geometry
// satisfies every Linux kernel packet_set_ring() invariant across typical and
// edge-case frame/batch/page sizes.
func TestComputeTxRingLayout(t *testing.T) {
	cases := []struct {
		name        string
		maxFrameLen int
		batchSize   int
		pageSize    int
	}{
		{"small DNS 4K page", 90, 100, 4096},
		{"DNS batch 256 4K page", 128, 256, 4096},
		{"tcpfake 3x256 batch 4K page", 140, 768, 4096},
		{"MTU 1514 4K page", 1514, 256, 4096},
		{"arm64 64K page", 128, 256, 65536},
		{"jumbo 4096 frame", 4096, 64, 4096},
		{"tiny inputs", 0, 0, 0},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ps := tc.pageSize
			if ps <= 0 {
				ps = 4096
			}
			l := computeTxRingLayout(tc.maxFrameLen, tc.batchSize, tc.pageSize)

			if l.frameSize%tpacketAlignment != 0 {
				t.Errorf("frameSize %d not aligned to %d", l.frameSize, tpacketAlignment)
			}
			wantMin := max(60, tc.maxFrameLen)
			if l.frameSize-tpacket2HdrLen < wantMin {
				t.Errorf("frameSize %d - hdrLen %d < maxFrameLen %d", l.frameSize, tpacket2HdrLen, wantMin)
			}
			if l.frameSize-tpacket2HdrSize < wantMin {
				t.Errorf("frameSize %d - hdrSize %d < maxFrameLen %d", l.frameSize, tpacket2HdrSize, wantMin)
			}
			if l.blockSize%ps != 0 {
				t.Errorf("blockSize %d not multiple of pageSize %d", l.blockSize, ps)
			}
			if l.blockSize < l.frameSize || l.blockSize%l.frameSize != 0 {
				t.Errorf("blockSize %d not divisible by frameSize %d", l.blockSize, l.frameSize)
			}
			framesPerBlock := l.blockSize / l.frameSize
			if l.frameNr != l.blockNr*framesPerBlock {
				t.Errorf("frameNr %d != blockNr %d * framesPerBlock %d", l.frameNr, l.blockNr, framesPerBlock)
			}
			if l.totalBytes != l.blockSize*l.blockNr {
				t.Errorf("totalBytes %d != blockSize %d * blockNr %d", l.totalBytes, l.blockSize, l.blockNr)
			}
			if l.frameNr < 2048 || l.frameNr < tc.batchSize*8 {
				t.Errorf("frameNr %d too small for batchSize %d", l.frameNr, tc.batchSize)
			}
		})
	}
}

func TestWorkerQuotaPreservesTotal(t *testing.T) {
	for _, tc := range []struct {
		total    int64
		nWorkers int
	}{
		{1024 * 1_000_000, 10},
		{100, 10},
		{103, 10},
		{7, 10},
		{1, 1},
	} {
		var sum int64
		for w := range tc.nWorkers {
			sum += workerQuota(tc.total, tc.nWorkers, w)
		}
		if sum != tc.total {
			t.Errorf("workerQuota(%d, %d) sum = %d, want %d", tc.total, tc.nWorkers, sum, tc.total)
		}
	}
}
