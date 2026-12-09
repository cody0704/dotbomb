//go:build !linux

package stress

func openFakeTx(ifName string, _ uint16, maxFrameLen, _ int) (fakeTx, error) {
	return openPcapFakeTx(ifName, maxFrameLen)
}
