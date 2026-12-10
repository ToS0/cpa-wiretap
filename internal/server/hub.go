package server

import (
	"encoding/json"
	"sync"
	"time"

	"github.com/ToS0/cpa-wiretap/internal/store"
)

// coalesce is how long notifications other than deltas are gathered.
const coalesce = 100 * time.Millisecond

// clientBuffer is how many messages a slow tab may lag behind before it is
// dropped; the browser then reconnects and loads everything anew.
const clientBuffer = 512

// Hub fans store updates out to the open tabs. Deltas go out at once, in
// order; turn, sessions and status notifications are gathered for a short
// while and sent once each. A tab fetches what a notification names.
type Hub struct {
	mu      sync.Mutex
	clients map[chan []byte]struct{}
	pending map[string]store.Update
	order   []string
	timer   *time.Timer
}

// NewHub returns a hub without tabs.
func NewHub() *Hub {
	return &Hub{clients: map[chan []byte]struct{}{}, pending: map[string]store.Update{}}
}

// Subscribe adds a tab; the channel closes when the hub drops it.
func (h *Hub) Subscribe() chan []byte {
	ch := make(chan []byte, clientBuffer)
	h.mu.Lock()
	h.clients[ch] = struct{}{}
	h.mu.Unlock()
	return ch
}

// Unsubscribe removes a tab.
func (h *Hub) Unsubscribe(ch chan []byte) {
	h.mu.Lock()
	if _, ok := h.clients[ch]; ok {
		delete(h.clients, ch)
		close(ch)
	}
	h.mu.Unlock()
}

// Publish takes a batch of updates; it is the store's notify function.
func (h *Hub) Publish(ups []store.Update) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.clients) == 0 {
		h.pending, h.order = map[string]store.Update{}, nil
		return
	}
	for _, u := range ups {
		switch u.Kind {
		case "delta":
			h.flushLocked()
			h.sendLocked(u)
		case "reset":
			h.pending, h.order = map[string]store.Update{}, nil
			h.sendLocked(u)
		default:
			key := u.Kind + "\x00" + u.Req
			if _, ok := h.pending[key]; !ok {
				h.order = append(h.order, key)
			}
			h.pending[key] = store.Update{Kind: u.Kind, Req: u.Req, Session: u.Session}
		}
	}
	if len(h.order) > 0 && h.timer == nil {
		h.timer = time.AfterFunc(coalesce, h.flush)
	}
}

func (h *Hub) flush() {
	h.mu.Lock()
	h.flushLocked()
	h.mu.Unlock()
}

func (h *Hub) flushLocked() {
	if h.timer != nil {
		h.timer.Stop()
		h.timer = nil
	}
	for _, key := range h.order {
		h.sendLocked(h.pending[key])
	}
	h.pending, h.order = map[string]store.Update{}, nil
}

func (h *Hub) sendLocked(u store.Update) {
	msg, err := json.Marshal(u)
	if err != nil {
		return
	}
	for ch := range h.clients {
		select {
		case ch <- msg:
		default:
			delete(h.clients, ch)
			close(ch)
		}
	}
}
