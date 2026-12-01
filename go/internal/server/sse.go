package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
)

type sseClient struct {
	ch chan string
}

// EventHub broadcasts Server-Sent Events (SSE) to all connected /api/v1/events listeners.
type EventHub struct {
	mu      sync.RWMutex
	clients map[*sseClient]struct{}
}

func NewEventHub() *EventHub {
	return &EventHub{
		clients: make(map[*sseClient]struct{}),
	}
}

func (h *EventHub) Publish(eventType string, payload any) {
	b, err := json.Marshal(payload)
	if err != nil {
		return
	}
	msg := fmt.Sprintf("event: %s\ndata: %s\n\n", eventType, string(b))

	h.mu.RLock()
	defer h.mu.RUnlock()
	for c := range h.clients {
		select {
		case c.ch <- msg:
		default:
			// Drop if slow consumer buffer is full
		}
	}
}

func (h *EventHub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.WriteHeader(http.StatusOK)

	client := &sseClient{ch: make(chan string, 64)}
	h.mu.Lock()
	h.clients[client] = struct{}{}
	h.mu.Unlock()

	defer func() {
		h.mu.Lock()
		delete(h.clients, client)
		h.mu.Unlock()
	}()

	// Initial connected event
	_, _ = fmt.Fprintf(w, "event: connected\ndata: {\"ok\":true,\"runtime\":\"go\"}\n\n")
	flusher.Flush()

	ctx := r.Context()
	for {
		select {
		case <-ctx.Done():
			return
		case msg := <-client.ch:
			_, _ = fmt.Fprint(w, msg)
			flusher.Flush()
		}
	}
}
