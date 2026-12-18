package udpserver

import (
	"testing"

	"masterdnsvpn-go/internal/arq"
	Enums "masterdnsvpn-go/internal/enums"
)

// ARQ workers may already be dispatching when session cleanup cancels them.
// Once cleanup returns, none of those late packets may repopulate its queue.
func TestFinalizedStreamRejectsLatePackets(t *testing.T) {
	server := newTestServerForCleanup()
	record := newTestSessionRecord(7)
	stream := record.getOrCreateStream(1, arq.Config{WindowSize: 32, RTO: 1, MaxRTO: 5}, nil, nil)
	// A protocol reset may still need to be transmitted while the upstream has
	// closed but ARQ has not finalized; only terminal cleanup seals the queue.
	stream.closeUpstreamOnly("CLOSED")
	if !stream.PushTXPacket(Enums.DefaultPacketPriority(Enums.PACKET_STREAM_RST), Enums.PACKET_STREAM_RST, 1, 0, 0, 0, 0, nil) {
		t.Fatal("protocol reset rejected before final cleanup")
	}
	server.cleanupClosedSession(record.ID, record)
	for _, packet := range []uint8{Enums.PACKET_STREAM_DATA, Enums.PACKET_STREAM_DATA_ACK, Enums.PACKET_STREAM_RST, Enums.PACKET_STREAM_RST_ACK} {
		if stream.PushTXPacket(Enums.DefaultPacketPriority(packet), packet, 1, 0, 0, 0, 0, nil) {
			t.Fatalf("closed stream accepted late packet type %d", packet)
		}
	}
	if stream.TXQueue.Size() != 0 {
		t.Fatal("closed stream queue was repopulated")
	}
}
