package events_test

import (
	"context"
	"fmt"
	"testing"
	"time"

	"pulse/services/internal/clock"
	"pulse/services/internal/events"
	"pulse/services/internal/testenv"
)

func TestPublishConsumeAckRedeliver(t *testing.T) {
	rdb := testenv.Redis(t)
	ctx := context.Background()
	prefix := fmt.Sprintf("test:%d:", time.Now().UnixNano())
	t.Cleanup(func() { rdb.Del(context.Background(), prefix+events.StreamSecurity) })
	bus := events.NewBus(rdb, clock.NewManual(time.Unix(1767225600, 0)), prefix)

	if err := bus.EnsureGroup(ctx, events.StreamSecurity, "notify"); err != nil {
		t.Fatal(err)
	}
	if err := bus.EnsureGroup(ctx, events.StreamSecurity, "notify"); err != nil {
		t.Fatalf("EnsureGroup not idempotent: %v", err)
	}
	for i := 0; i < 3; i++ {
		if _, err := bus.Publish(ctx, events.StreamSecurity, events.Event{
			Type: "session.refresh_reuse", UserID: "usr_x", Data: events.Data(map[string]int{"i": i}),
		}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := bus.Publish(ctx, events.StreamSecurity, events.Event{}); err == nil {
		t.Fatal("event without type accepted")
	}
	got, err := bus.Read(ctx, events.StreamSecurity, "notify", "c1", 10, 0)
	if err != nil || len(got) != 3 {
		t.Fatalf("read: %v %d", err, len(got))
	}
	if got[0].Type != "session.refresh_reuse" || got[0].ID == "" || got[0].Time.Unix() != 1767225600 || string(got[0].Data) != `{"i":0}` {
		t.Fatalf("event: %+v", got[0])
	}
	// Unacked entries are redelivered to the same consumer.
	again, _ := bus.Read(ctx, events.StreamSecurity, "notify", "c1", 10, 0)
	if len(again) != 3 {
		t.Fatalf("redelivery: %d", len(again))
	}
	if err := bus.Ack(ctx, events.StreamSecurity, "notify", got[0].StreamID, got[1].StreamID, got[2].StreamID); err != nil {
		t.Fatal(err)
	}
	after, _ := bus.Read(ctx, events.StreamSecurity, "notify", "c1", 10, 0)
	if len(after) != 0 {
		t.Fatalf("acked events redelivered: %d", len(after))
	}
	// An independent group sees every event.
	_ = bus.EnsureGroup(ctx, events.StreamSecurity, "audit")
	other, _ := bus.Read(ctx, events.StreamSecurity, "audit", "a1", 10, 0)
	if len(other) != 3 {
		t.Fatalf("second group: %d", len(other))
	}
}
