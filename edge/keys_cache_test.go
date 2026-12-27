package edge_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"hanzo.ai/authz/edge"
)

// A key IAM published after the cache filled resolves on the next lookup, with no wait
// for the TTL: a token naming a kid the set does not hold makes the cache ask again.
func TestKeysRefetchForAnUnknownKid(t *testing.T) {
	pkA, _ := mustMLDSAKey(t)
	pkB, _ := mustMLDSAKey(t)
	var withB atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		set := []map[string]any{mldsaJWK("a", pkA)}
		if withB.Load() {
			set = append(set, mldsaJWK("b", pkB))
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": set})
	}))
	defer srv.Close()

	defer edge.SetRefetchFloor(30 * time.Millisecond)()
	keys := edge.NewKeys(srv.URL, time.Hour)
	if len(keys.Resolve("a")) != 1 {
		t.Fatal("a not resolved")
	}
	withB.Store(true)
	// Inside the floor the cache does not ask again: a sprayed kid cannot make it.
	if len(keys.Resolve("b")) != 0 {
		t.Fatal("b resolved inside the refetch floor")
	}
	time.Sleep(60 * time.Millisecond)
	if len(keys.Resolve("b")) != 1 {
		t.Fatal("a key published after the cache filled did not resolve once the floor passed")
	}
}

// A publisher that fails is asked once per floor, not once per request, and the set the
// cache holds keeps serving until it is too old.
func TestKeysFailingPublisherIsAskedOncePerFloor(t *testing.T) {
	pk, _ := mustMLDSAKey(t)
	var hits atomic.Int32
	var down atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		if down.Load() {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]any{mldsaJWK("k", pk)}})
	}))
	defer srv.Close()

	defer edge.SetRefetchFloor(20 * time.Millisecond)()
	defer edge.SetMinStale(0)()
	keys := edge.NewKeys(srv.URL, 50*time.Millisecond)
	if len(keys.Resolve("k")) != 1 {
		t.Fatal("k not resolved")
	}
	down.Store(true)
	time.Sleep(70 * time.Millisecond) // past the TTL and the floor
	before := hits.Load()
	for i := 0; i < 50; i++ {
		keys.Resolve("k")
	}
	if got := hits.Load() - before; got > 1 {
		t.Fatalf("a failing publisher was asked %d times for 50 lookups", got)
	}
	if len(keys.Resolve("k")) != 1 {
		t.Fatal("the held set was not served while the publisher is down")
	}
	// A set the publisher has not renewed for four TTLs is not served: a key it
	// removed does not verify for as long as the publisher stays down.
	time.Sleep(250 * time.Millisecond)
	if len(keys.Resolve("k")) != 0 {
		t.Fatal("a set older than four TTLs was served")
	}
}

// While one fetch is in flight, a caller that holds a set serves it instead of queueing
// behind the network.
func TestKeysSlowPublisherDoesNotStallCallers(t *testing.T) {
	pk, _ := mustMLDSAKey(t)
	var n atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if n.Add(1) > 1 {
			time.Sleep(800 * time.Millisecond)
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]any{mldsaJWK("k", pk)}})
	}))
	defer srv.Close()

	defer edge.SetRefetchFloor(5 * time.Millisecond)()
	keys := edge.NewKeys(srv.URL, 20*time.Millisecond)
	keys.Resolve("k")
	time.Sleep(40 * time.Millisecond)

	start := time.Now()
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); keys.Resolve("k") }()
	}
	wg.Wait()
	// One caller pays for the fetch; the other seven are not made to wait for it in turn.
	if el := time.Since(start); el > 1500*time.Millisecond {
		t.Fatalf("8 concurrent lookups took %v: fetches serialize", el)
	}
}

func TestKeysConcurrentResolveHeldRefresh(t *testing.T) {
	pkA, _ := mustMLDSAKey(t)
	pkB, _ := mustMLDSAKey(t)
	var rotated atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		set := []map[string]any{mldsaJWK("a", pkA)}
		if rotated.Load() {
			set = append(set, mldsaJWK("b", pkB))
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": set})
	}))
	defer srv.Close()

	defer edge.SetRefetchFloor(5 * time.Millisecond)()
	keys := edge.NewKeys(srv.URL, 10*time.Millisecond)
	if len(keys.Resolve("a")) != 1 {
		t.Fatal("initial resolve failed")
	}

	var wg sync.WaitGroup
	for g := range 8 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := range 200 {
				if id == 0 && i == 50 {
					rotated.Store(true)
				}
				if i%2 == 0 {
					if len(keys.Resolve("a")) != 1 {
						t.Errorf("Resolve(a) lost key")
						return
					}
				} else {
					if len(keys.Held("a")) != 1 {
						t.Errorf("Held(a) lost key")
						return
					}
				}
				if i == 100 {
					time.Sleep(15 * time.Millisecond)
				}
			}
		}(g)
	}
	wg.Wait()
	if len(keys.Resolve("b")) != 1 {
		t.Fatal("rotated key b did not resolve")
	}
}
