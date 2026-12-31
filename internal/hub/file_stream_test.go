package hub_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"

	"github.com/polyglot-acp/polyglot-server/internal/auth"
	"github.com/polyglot-acp/polyglot-server/internal/hub"
	"github.com/polyglot-acp/polyglot-server/internal/protocol"
)

func newFileStreamTestServer(t *testing.T, opts ...hub.Option) (*auth.Store, *hub.Hub, *httptest.Server) {
	t.Helper()
	store, err := auth.Open("")
	if err != nil {
		t.Fatalf("auth.Open() error = %v", err)
	}
	h := hub.New(opts...)
	mux := http.NewServeMux()
	requireAuth := auth.RequireBearer(store)
	requireNodeAuth := auth.RequireBearerOrWorker(store)
	mux.Handle("/v1/ws", requireNodeAuth(http.HandlerFunc(h.ServeWS)))
	mux.Handle("/v1/nodes/{nodeId}/files/raw", requireAuth(http.HandlerFunc(h.ServeNodeFileRawDownload)))
	mux.Handle("/v1/nodes/{nodeId}/file-streams/{streamId}", requireNodeAuth(http.HandlerFunc(h.ServeNodeFileStreamUpload)))
	srv := httptest.NewServer(mux)
	t.Cleanup(func() {
		h.Close()
		srv.Close()
	})
	return store, h, srv
}

func pairTokenForUser(t *testing.T, store *auth.Store, userID, name, role string) string {
	t.Helper()
	code, err := store.GeneratePairingCodeForUser(5*time.Minute, name, userID)
	if err != nil {
		t.Fatalf("GeneratePairingCodeForUser(%s, %s) error = %v", userID, name, err)
	}
	_, token, err := store.RedeemPairingCode(code.Code, name, role)
	if err != nil {
		t.Fatalf("RedeemPairingCode(%s) error = %v", name, err)
	}
	return token
}

func waitForActiveStreams(t *testing.T, h *hub.Hub, want int) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if h.ActiveFileStreamCount() == want {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("ActiveFileStreamCount() = %d, want %d", h.ActiveFileStreamCount(), want)
}

func TestFileStreamHappyPathEndToEnd(t *testing.T) {
	store, h, srv := newFileStreamTestServer(t)

	nodeToken := pairTokenForUser(t, store, "usr_alice", "desktop-a", auth.RoleNode)
	clientToken := pairTokenForUser(t, store, "usr_alice", "mobile-a", auth.RoleClient)

	nodeWS := dialWithToken(t, srv, nodeToken)
	registerNode(t, nodeWS, "node-a", "Desktop A", nil)

	payloadBytes := make([]byte, 256*1024+137)
	if _, err := rand.Read(payloadBytes); err != nil {
		t.Fatalf("rand.Read error = %v", err)
	}
	wantETag := `"sha256-deadbeef"`

	nodeErrCh := make(chan error, 1)
	go func() {
		env := readUntilType(t, nodeWS, protocol.TypeNodeFileStreamPull)
		pull, err := protocol.DecodePayload[protocol.NodeFileStreamPullPayload](env)
		if err != nil {
			nodeErrCh <- err
			return
		}
		if err := protocol.ValidatePayload(env.Type, env.Payload); err != nil {
			nodeErrCh <- fmt.Errorf("pull payload failed SoT schema validation: %w", err)
			return
		}
		if pull.Source == nil ||
			pull.Source.Kind != protocol.FileStreamSourceKindPath ||
			pull.Source.Path != "screenshots/hero.png" ||
			pull.Source.WorkspacePath == nil || *pull.Source.WorkspacePath != "/repo" ||
			pull.MaxWidth == nil || *pull.MaxWidth != 720 {
			nodeErrCh <- fmt.Errorf("unexpected pull payload: %+v", pull)
			return
		}
		putURL := fmt.Sprintf("%s/v1/nodes/%s/file-streams/%s", srv.URL, env.NodeID, pull.StreamID)
		putReq, err := http.NewRequest(http.MethodPut, putURL, bytes.NewReader(payloadBytes))
		if err != nil {
			nodeErrCh <- err
			return
		}
		putReq.Header.Set("Authorization", "Bearer "+nodeToken)
		putReq.Header.Set("Content-Type", "image/png")
		putReq.Header.Set("ETag", wantETag)
		putReq.ContentLength = int64(len(payloadBytes))

		putResp, err := http.DefaultClient.Do(putReq)
		if err != nil {
			nodeErrCh <- err
			return
		}
		defer putResp.Body.Close()
		if putResp.StatusCode != http.StatusOK {
			b, _ := io.ReadAll(putResp.Body)
			nodeErrCh <- fmt.Errorf("PUT status = %d, body = %s", putResp.StatusCode, string(b))
			return
		}
		nodeErrCh <- nil
	}()

	getURL := srv.URL + "/v1/nodes/node-a/files/raw?path=" + url.QueryEscape("screenshots/hero.png") +
		"&workspacePath=" + url.QueryEscape("/repo") + "&maxWidth=720"
	getReq, err := http.NewRequest(http.MethodGet, getURL, nil)
	if err != nil {
		t.Fatalf("http.NewRequest GET error = %v", err)
	}
	getReq.Header.Set("Authorization", "Bearer "+clientToken)

	resp, err := http.DefaultClient.Do(getReq)
	if err != nil {
		t.Fatalf("GET raw file error = %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("GET status = %d, want 200 (body=%s)", resp.StatusCode, string(b))
	}
	if got := resp.Header.Get("Content-Type"); got != "image/png" {
		t.Fatalf("Content-Type = %q, want image/png", got)
	}
	if got := resp.Header.Get("ETag"); got != wantETag {
		t.Fatalf("ETag = %q, want %q", got, wantETag)
	}
	if resp.ContentLength != int64(len(payloadBytes)) {
		t.Fatalf("Content-Length = %d, want %d", resp.ContentLength, len(payloadBytes))
	}
	gotBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("ReadAll GET body error = %v", err)
	}
	if !bytes.Equal(gotBytes, payloadBytes) {
		t.Fatalf("downloaded bytes mismatch: got %d bytes, want %d bytes", len(gotBytes), len(payloadBytes))
	}
	if err := <-nodeErrCh; err != nil {
		t.Fatalf("node producer error = %v", err)
	}
	waitForActiveStreams(t, h, 0)
}

func TestFileStreamNodeReportsErrorFast(t *testing.T) {
	store, h, srv := newFileStreamTestServer(t)

	nodeToken := pairTokenForUser(t, store, "usr_alice", "desktop-a", auth.RoleNode)
	clientToken := pairTokenForUser(t, store, "usr_alice", "mobile-a", auth.RoleClient)

	nodeWS := dialWithToken(t, srv, nodeToken)
	registerNode(t, nodeWS, "node-a", "Desktop A", nil)

	go func() {
		env := readUntilType(t, nodeWS, protocol.TypeNodeFileStreamPull)
		pull, _ := protocol.DecodePayload[protocol.NodeFileStreamPullPayload](env)
		errEnv, _ := protocol.NewEnvelope(protocol.TypeNodeFileStreamError, protocol.NodeFileStreamErrorPayload{
			NodeID:   "node-a",
			StreamID: pull.StreamID,
			Code:     "file_not_found",
			Message:  "missing.png not found",
		})
		errEnv.NodeID = "node-a"
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = wsjson.Write(ctx, nodeWS, errEnv)
	}()

	getReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/v1/nodes/node-a/files/raw?path=missing.png", nil)
	getReq.Header.Set("Authorization", "Bearer "+clientToken)
	resp, err := http.DefaultClient.Do(getReq)
	if err != nil {
		t.Fatalf("GET missing file error = %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", resp.StatusCode)
	}
	waitForActiveStreams(t, h, 0)
}

func TestFileStreamHandshakeTimeout(t *testing.T) {
	store, h, srv := newFileStreamTestServer(t, hub.WithFileStreamHandshakeTimeout(120*time.Millisecond))

	nodeToken := pairTokenForUser(t, store, "usr_alice", "desktop-a", auth.RoleNode)
	clientToken := pairTokenForUser(t, store, "usr_alice", "mobile-a", auth.RoleClient)

	nodeWS := dialWithToken(t, srv, nodeToken)
	registerNode(t, nodeWS, "node-a", "Desktop A", nil)

	// Node receives pull but intentionally never responds.
	getReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/v1/nodes/node-a/files/raw?path=slow.png", nil)
	getReq.Header.Set("Authorization", "Bearer "+clientToken)
	resp, err := http.DefaultClient.Do(getReq)
	if err != nil {
		t.Fatalf("GET timeout error = %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusGatewayTimeout {
		t.Fatalf("status = %d, want 504", resp.StatusCode)
	}
	waitForActiveStreams(t, h, 0)
}

func TestFileStreamClientCancelAbortsProducer(t *testing.T) {
	store, h, srv := newFileStreamTestServer(t)

	nodeToken := pairTokenForUser(t, store, "usr_alice", "desktop-a", auth.RoleNode)
	clientToken := pairTokenForUser(t, store, "usr_alice", "mobile-a", auth.RoleClient)

	nodeWS := dialWithToken(t, srv, nodeToken)
	registerNode(t, nodeWS, "node-a", "Desktop A", nil)

	producerAborted := make(chan struct{})
	firstChunkWritten := make(chan struct{})
	go func() {
		defer close(producerAborted)
		env := readUntilType(t, nodeWS, protocol.TypeNodeFileStreamPull)
		pull, _ := protocol.DecodePayload[protocol.NodeFileStreamPullPayload](env)

		pr, pw := io.Pipe()
		go func() {
			defer pw.Close()
			chunk := bytes.Repeat([]byte("A"), 16*1024)
			if _, err := pw.Write(chunk); err != nil {
				return
			}
			close(firstChunkWritten)
			// Keep writing until Hub aborts the PUT after GET cancels.
			for i := 0; i < 1024; i++ {
				if _, err := pw.Write(chunk); err != nil {
					return
				}
				time.Sleep(5 * time.Millisecond)
			}
		}()

		putURL := fmt.Sprintf("%s/v1/nodes/%s/file-streams/%s", srv.URL, env.NodeID, pull.StreamID)
		putReq, _ := http.NewRequest(http.MethodPut, putURL, pr)
		putReq.Header.Set("Authorization", "Bearer "+nodeToken)
		putReq.Header.Set("Content-Type", "application/octet-stream")
		putResp, err := http.DefaultClient.Do(putReq)
		if err == nil {
			_ = putResp.Body.Close()
		}
		_ = pr.Close()
	}()

	getCtx, cancelGet := context.WithCancel(context.Background())
	getReq, _ := http.NewRequestWithContext(getCtx, http.MethodGet, srv.URL+"/v1/nodes/node-a/files/raw?path=large.bin", nil)
	getReq.Header.Set("Authorization", "Bearer "+clientToken)
	resp, err := http.DefaultClient.Do(getReq)
	if err != nil {
		t.Fatalf("GET start error = %v", err)
	}
	buf := make([]byte, 1024)
	if _, err := io.ReadFull(resp.Body, buf); err != nil {
		t.Fatalf("initial ReadFull error = %v", err)
	}
	<-firstChunkWritten
	cancelGet()
	_ = resp.Body.Close()

	select {
	case <-producerAborted:
	case <-time.After(3 * time.Second):
		t.Fatalf("producer PUT did not abort promptly after GET cancellation")
	}
	waitForActiveStreams(t, h, 0)
}

func TestFileStreamPerUserConcurrencyCap(t *testing.T) {
	store, h, srv := newFileStreamTestServer(t, hub.WithFileStreamHandshakeTimeout(5*time.Second))

	nodeToken := pairTokenForUser(t, store, "usr_alice", "desktop-a", auth.RoleNode)
	clientToken := pairTokenForUser(t, store, "usr_alice", "mobile-a", auth.RoleClient)

	nodeWS := dialWithToken(t, srv, nodeToken)
	registerNode(t, nodeWS, "node-a", "Desktop A", nil)

	// Drain 8 pull messages on the node without answering yet so all 8 stay active.
	pulls := make(chan protocol.NodeFileStreamPullPayload, 16)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		for i := 0; i < hub.DefaultMaxFileStreamsPerUser; i++ {
			var env protocol.Envelope
			for {
				if err := wsjson.Read(ctx, nodeWS, &env); err != nil {
					return
				}
				if env.Type == protocol.TypeNodeFileStreamPull {
					p, err := protocol.DecodePayload[protocol.NodeFileStreamPullPayload](env)
					if err == nil {
						pulls <- p
					}
					break
				}
			}
		}
	}()

	var wg sync.WaitGroup
	getCtx, cancelAll := context.WithCancel(context.Background())
	defer cancelAll()

	for i := 0; i < hub.DefaultMaxFileStreamsPerUser; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			req, _ := http.NewRequestWithContext(
				getCtx,
				http.MethodGet,
				fmt.Sprintf("%s/v1/nodes/node-a/files/raw?path=file_%d.png", srv.URL, idx),
				nil,
			)
			req.Header.Set("Authorization", "Bearer "+clientToken)
			resp, err := http.DefaultClient.Do(req)
			if err == nil {
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
			}
		}(i)
	}

	// Wait until all 8 streams are registered and pulled.
	for i := 0; i < hub.DefaultMaxFileStreamsPerUser; i++ {
		select {
		case <-pulls:
		case <-time.After(3 * time.Second):
			t.Fatalf("timed out waiting for pull #%d", i+1)
		}
	}
	waitForActiveStreams(t, h, hub.DefaultMaxFileStreamsPerUser)

	// 9th concurrent stream MUST be rejected with 429 Too Many Requests.
	req9, _ := http.NewRequest(http.MethodGet, srv.URL+"/v1/nodes/node-a/files/raw?path=file_9.png", nil)
	req9.Header.Set("Authorization", "Bearer "+clientToken)
	resp9, err := http.DefaultClient.Do(req9)
	if err != nil {
		t.Fatalf("9th GET error = %v", err)
	}
	resp9.Body.Close()
	if resp9.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("9th GET status = %d, want 429", resp9.StatusCode)
	}

	// Cancel the 8 in-flight streams and confirm recovery to 0 and acceptance of a new stream.
	cancelAll()
	wg.Wait()
	waitForActiveStreams(t, h, 0)

	go func() {
		env := readUntilType(t, nodeWS, protocol.TypeNodeFileStreamPull)
		pull, _ := protocol.DecodePayload[protocol.NodeFileStreamPullPayload](env)
		putURL := fmt.Sprintf("%s/v1/nodes/%s/file-streams/%s", srv.URL, env.NodeID, pull.StreamID)
		putReq, _ := http.NewRequest(http.MethodPut, putURL, bytes.NewReader([]byte("ok")))
		putReq.Header.Set("Authorization", "Bearer "+nodeToken)
		putResp, err := http.DefaultClient.Do(putReq)
		if err == nil {
			_ = putResp.Body.Close()
		}
	}()

	reqRecovered, _ := http.NewRequest(http.MethodGet, srv.URL+"/v1/nodes/node-a/files/raw?path=recovered.txt", nil)
	reqRecovered.Header.Set("Authorization", "Bearer "+clientToken)
	respRec, err := http.DefaultClient.Do(reqRecovered)
	if err != nil {
		t.Fatalf("recovered GET error = %v", err)
	}
	bodyRec, _ := io.ReadAll(respRec.Body)
	respRec.Body.Close()
	if respRec.StatusCode != http.StatusOK || string(bodyRec) != "ok" {
		t.Fatalf("recovered GET status=%d body=%q, want 200 \"ok\"", respRec.StatusCode, string(bodyRec))
	}
	waitForActiveStreams(t, h, 0)
}

func TestFileStreamCrossTenantIsolation(t *testing.T) {
	store, h, srv := newFileStreamTestServer(t, hub.WithFileStreamHandshakeTimeout(2*time.Second))

	aliceNodeToken := pairTokenForUser(t, store, "usr_alice", "alice-desktop", auth.RoleNode)
	aliceClientToken := pairTokenForUser(t, store, "usr_alice", "alice-mobile", auth.RoleClient)
	bobClientToken := pairTokenForUser(t, store, "usr_bob", "bob-mobile", auth.RoleClient)

	aliceNodeWS := dialWithToken(t, srv, aliceNodeToken)
	registerNode(t, aliceNodeWS, "node-alice", "Alice Desktop", nil)

	// 1. Bob MUST NOT be allowed to GET files from Alice's node -> 403 Forbidden.
	bobGet, _ := http.NewRequest(http.MethodGet, srv.URL+"/v1/nodes/node-alice/files/raw?path=secret.png", nil)
	bobGet.Header.Set("Authorization", "Bearer "+bobClientToken)
	bobResp, err := http.DefaultClient.Do(bobGet)
	if err != nil {
		t.Fatalf("bob GET error = %v", err)
	}
	bobResp.Body.Close()
	if bobResp.StatusCode != http.StatusForbidden {
		t.Fatalf("bob GET status = %d, want 403", bobResp.StatusCode)
	}
	waitForActiveStreams(t, h, 0)

	// 2. While Alice has an active stream, neither Bob nor Alice's mobile client may spoof PUT -> 403 Forbidden.
	pullCh := make(chan protocol.NodeFileStreamPullPayload, 1)
	go func() {
		env := readUntilType(t, aliceNodeWS, protocol.TypeNodeFileStreamPull)
		pull, _ := protocol.DecodePayload[protocol.NodeFileStreamPullPayload](env)
		pullCh <- pull
	}()

	getDone := make(chan int, 1)
	go func() {
		req, _ := http.NewRequest(http.MethodGet, srv.URL+"/v1/nodes/node-alice/files/raw?path=photo.png", nil)
		req.Header.Set("Authorization", "Bearer "+aliceClientToken)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			getDone <- 0
			return
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		getDone <- resp.StatusCode
	}()

	var pull protocol.NodeFileStreamPullPayload
	select {
	case pull = <-pullCh:
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for alice pull")
	}

	putURL := fmt.Sprintf("%s/v1/nodes/%s/file-streams/%s", srv.URL, "node-alice", pull.StreamID)

	// Bob tries PUT -> 403.
	bobPut, _ := http.NewRequest(http.MethodPut, putURL, bytes.NewReader([]byte("evil")))
	bobPut.Header.Set("Authorization", "Bearer "+bobClientToken)
	bobPutResp, err := http.DefaultClient.Do(bobPut)
	if err != nil {
		t.Fatalf("bob PUT error = %v", err)
	}
	bobPutResp.Body.Close()
	if bobPutResp.StatusCode != http.StatusForbidden {
		t.Fatalf("bob PUT status = %d, want 403", bobPutResp.StatusCode)
	}

	// Alice's mobile client (different device ID) tries PUT -> 403.
	clientSpoofPut, _ := http.NewRequest(http.MethodPut, putURL, bytes.NewReader([]byte("spoof")))
	clientSpoofPut.Header.Set("Authorization", "Bearer "+aliceClientToken)
	clientSpoofResp, err := http.DefaultClient.Do(clientSpoofPut)
	if err != nil {
		t.Fatalf("client spoof PUT error = %v", err)
	}
	clientSpoofResp.Body.Close()
	if clientSpoofResp.StatusCode != http.StatusForbidden {
		t.Fatalf("client spoof PUT status = %d, want 403", clientSpoofResp.StatusCode)
	}

	// Legitimate Alice node completes the stream -> 200 OK.
	nodePut, _ := http.NewRequest(http.MethodPut, putURL, bytes.NewReader([]byte("real")))
	nodePut.Header.Set("Authorization", "Bearer "+aliceNodeToken)
	nodePutResp, err := http.DefaultClient.Do(nodePut)
	if err != nil {
		t.Fatalf("legitimate node PUT error = %v", err)
	}
	nodePutResp.Body.Close()
	if nodePutResp.StatusCode != http.StatusOK {
		t.Fatalf("legitimate node PUT status = %d, want 200", nodePutResp.StatusCode)
	}

	if gotStatus := <-getDone; gotStatus != http.StatusOK {
		t.Fatalf("alice GET status = %d, want 200", gotStatus)
	}
	waitForActiveStreams(t, h, 0)

	// Confirm closing websocket cleanly doesn't fail anything.
	if err := aliceNodeWS.Close(websocket.StatusNormalClosure, "done"); err != nil && !errors.Is(err, context.Canceled) {
		t.Logf("close ws: %v", err)
	}
}

func TestFileStreamIfNoneMatchNotModified(t *testing.T) {
	store, h, srv := newFileStreamTestServer(t)

	nodeToken := pairTokenForUser(t, store, "usr_alice", "desktop-etag", auth.RoleNode)
	clientToken := pairTokenForUser(t, store, "usr_alice", "mobile-etag", auth.RoleClient)

	nodeWS := dialWithToken(t, srv, nodeToken)
	registerNode(t, nodeWS, "node-etag", "Desktop ETag", nil)

	const wantETag = `"1024-1700000000000-w720"`

	nodeErrCh := make(chan error, 1)
	go func() {
		env := readUntilType(t, nodeWS, protocol.TypeNodeFileStreamPull)
		pull, err := protocol.DecodePayload[protocol.NodeFileStreamPullPayload](env)
		if err != nil {
			nodeErrCh <- err
			return
		}
		if pull.IfNoneMatch != wantETag {
			nodeErrCh <- fmt.Errorf("pull.IfNoneMatch = %q, want %q", pull.IfNoneMatch, wantETag)
			return
		}
		notModEnv, err := protocol.NewEnvelope(protocol.TypeNodeFileStreamError, protocol.NodeFileStreamErrorPayload{
			NodeID:     "node-etag",
			StreamID:   pull.StreamID,
			Code:       "not_modified",
			Message:    "Not Modified",
			StatusCode: http.StatusNotModified,
			ETag:       wantETag,
		})
		if err != nil {
			nodeErrCh <- err
			return
		}
		notModEnv.NodeID = "node-etag"
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		nodeErrCh <- wsjson.Write(ctx, nodeWS, notModEnv)
	}()

	req, err := http.NewRequest(
		http.MethodGet,
		srv.URL+"/v1/nodes/node-etag/files/raw?path=chibi.gif",
		nil,
	)
	if err != nil {
		t.Fatalf("new GET: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+clientToken)
	req.Header.Set("If-None-Match", wantETag)

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET failed: %v", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	if resp.StatusCode != http.StatusNotModified {
		t.Fatalf("GET status = %d, want 304 (body=%s)", resp.StatusCode, string(body))
	}
	if len(body) != 0 {
		t.Fatalf("304 body length = %d, want 0", len(body))
	}
	if gotETag := resp.Header.Get("ETag"); gotETag != wantETag {
		t.Fatalf("ETag = %q, want %q", gotETag, wantETag)
	}
	if err := <-nodeErrCh; err != nil {
		t.Fatalf("node goroutine error: %v", err)
	}
	waitForActiveStreams(t, h, 0)
}

func TestFileStreamMidBodyProducerAbortDoesNotReturnClean200(t *testing.T) {
	store, h, srv := newFileStreamTestServer(t)

	nodeToken := pairTokenForUser(t, store, "usr_alice", "desktop-abort", auth.RoleNode)
	clientToken := pairTokenForUser(t, store, "usr_alice", "mobile-abort", auth.RoleClient)

	nodeWS := dialWithToken(t, srv, nodeToken)
	registerNode(t, nodeWS, "node-abort", "Desktop Abort", nil)

	firstChunkRead := make(chan struct{})
	producerDone := make(chan struct{})
	go func() {
		defer close(producerDone)
		env := readUntilType(t, nodeWS, protocol.TypeNodeFileStreamPull)
		pull, err := protocol.DecodePayload[protocol.NodeFileStreamPullPayload](env)
		if err != nil {
			return
		}

		pr, pw := io.Pipe()
		putCtx, cancelPut := context.WithCancel(context.Background())
		defer cancelPut()

		go func() {
			// Write initial chunk over chunked transfer (unknown Content-Length),
			// wait until the consumer reads it, then abruptly abort the PUT.
			_, _ = pw.Write(bytes.Repeat([]byte("X"), 32*1024))
			<-firstChunkRead
			_ = pw.CloseWithError(errors.New("simulated disk read failure"))
			cancelPut()
		}()

		putURL := fmt.Sprintf("%s/v1/nodes/%s/file-streams/%s", srv.URL, env.NodeID, pull.StreamID)
		putReq, _ := http.NewRequestWithContext(putCtx, http.MethodPut, putURL, pr)
		putReq.Header.Set("Authorization", "Bearer "+nodeToken)
		putReq.Header.Set("Content-Type", "image/png")
		putResp, err := http.DefaultClient.Do(putReq)
		if err == nil {
			_, _ = io.Copy(io.Discard, putResp.Body)
			_ = putResp.Body.Close()
		}
		_ = pr.Close()
	}()

	getReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/v1/nodes/node-abort/files/raw?path=broken.png", nil)
	getReq.Header.Set("Authorization", "Bearer "+clientToken)
	resp, err := http.DefaultClient.Do(getReq)
	if err != nil {
		t.Fatalf("GET initial headers error = %v", err)
	}
	defer resp.Body.Close()

	// Read first bytes to ensure the stream is mid-body, then signal producer abort.
	head := make([]byte, 1024)
	if _, err := io.ReadFull(resp.Body, head); err != nil {
		t.Fatalf("expected initial body bytes before abort, got err = %v", err)
	}
	close(firstChunkRead)

	_, readErr := io.ReadAll(resp.Body)
	if readErr == nil {
		t.Fatalf("expected non-nil read error after mid-body producer abort, got clean EOF")
	}

	<-producerDone
	waitForActiveStreams(t, h, 0)
}

func TestFileStreamRejectsUploadExceedingMaxBytes(t *testing.T) {
	const testLimit int64 = 16 * 1024
	store, h, srv := newFileStreamTestServer(t, hub.WithMaxFileStreamBytes(testLimit))

	nodeToken := pairTokenForUser(t, store, "usr_alice", "desktop-cap", auth.RoleNode)
	clientToken := pairTokenForUser(t, store, "usr_alice", "mobile-cap", auth.RoleClient)

	nodeWS := dialWithToken(t, srv, nodeToken)
	registerNode(t, nodeWS, "node-cap", "Desktop Cap", nil)

	// 1. Exact limit upload succeeds with 200 OK.
	exactBytes := bytes.Repeat([]byte("A"), int(testLimit))
	exactPutStatus := make(chan int, 1)
	go func() {
		env := readUntilType(t, nodeWS, protocol.TypeNodeFileStreamPull)
		pull, _ := protocol.DecodePayload[protocol.NodeFileStreamPullPayload](env)
		putURL := fmt.Sprintf("%s/v1/nodes/%s/file-streams/%s", srv.URL, env.NodeID, pull.StreamID)
		putReq, _ := http.NewRequest(http.MethodPut, putURL, bytes.NewReader(exactBytes))
		putReq.Header.Set("Authorization", "Bearer "+nodeToken)
		putReq.Header.Set("Content-Type", "application/octet-stream")
		putResp, err := http.DefaultClient.Do(putReq)
		if err != nil {
			exactPutStatus <- 0
			return
		}
		_, _ = io.Copy(io.Discard, putResp.Body)
		putResp.Body.Close()
		exactPutStatus <- putResp.StatusCode
	}()

	reqExact, _ := http.NewRequest(http.MethodGet, srv.URL+"/v1/nodes/node-cap/files/raw?path=exact.bin", nil)
	reqExact.Header.Set("Authorization", "Bearer "+clientToken)
	respExact, err := http.DefaultClient.Do(reqExact)
	if err != nil {
		t.Fatalf("exact GET error = %v", err)
	}
	gotExact, err := io.ReadAll(respExact.Body)
	respExact.Body.Close()
	if err != nil || respExact.StatusCode != http.StatusOK || !bytes.Equal(gotExact, exactBytes) {
		t.Fatalf("exact GET status=%d len=%d err=%v, want 200 len=%d", respExact.StatusCode, len(gotExact), err, len(exactBytes))
	}
	if st := <-exactPutStatus; st != http.StatusOK {
		t.Fatalf("exact PUT status = %d, want 200", st)
	}
	waitForActiveStreams(t, h, 0)

	// 2. Declared Content-Length exceeding limit fails fast with 413 on both PUT and GET.
	declaredPutStatus := make(chan int, 1)
	go func() {
		env := readUntilType(t, nodeWS, protocol.TypeNodeFileStreamPull)
		pull, _ := protocol.DecodePayload[protocol.NodeFileStreamPullPayload](env)
		putURL := fmt.Sprintf("%s/v1/nodes/%s/file-streams/%s", srv.URL, env.NodeID, pull.StreamID)
		over := bytes.Repeat([]byte("B"), int(testLimit)+1)
		putReq, _ := http.NewRequest(http.MethodPut, putURL, bytes.NewReader(over))
		putReq.Header.Set("Authorization", "Bearer "+nodeToken)
		putReq.Header.Set("Content-Type", "application/octet-stream")
		putReq.ContentLength = int64(len(over))
		putResp, err := http.DefaultClient.Do(putReq)
		if err != nil {
			declaredPutStatus <- 0
			return
		}
		_, _ = io.Copy(io.Discard, putResp.Body)
		putResp.Body.Close()
		declaredPutStatus <- putResp.StatusCode
	}()

	reqDeclared, _ := http.NewRequest(http.MethodGet, srv.URL+"/v1/nodes/node-cap/files/raw?path=declared_big.bin", nil)
	reqDeclared.Header.Set("Authorization", "Bearer "+clientToken)
	respDeclared, err := http.DefaultClient.Do(reqDeclared)
	if err != nil {
		t.Fatalf("declared oversize GET error = %v", err)
	}
	_, _ = io.Copy(io.Discard, respDeclared.Body)
	respDeclared.Body.Close()
	if respDeclared.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("declared oversize GET status = %d, want 413", respDeclared.StatusCode)
	}
	if st := <-declaredPutStatus; st != http.StatusRequestEntityTooLarge {
		t.Fatalf("declared oversize PUT status = %d, want 413", st)
	}
	waitForActiveStreams(t, h, 0)

	// 3. Chunked (unknown Content-Length) upload exceeding limit returns 413 to PUT
	// and aborts the GET stream instead of delivering a clean 200 OK.
	chunkedPutStatus := make(chan int, 1)
	go func() {
		env := readUntilType(t, nodeWS, protocol.TypeNodeFileStreamPull)
		pull, _ := protocol.DecodePayload[protocol.NodeFileStreamPullPayload](env)
		pr, pw := io.Pipe()
		go func() {
			defer pw.Close()
			_, _ = pw.Write(bytes.Repeat([]byte("C"), int(testLimit)+1024))
		}()
		putURL := fmt.Sprintf("%s/v1/nodes/%s/file-streams/%s", srv.URL, env.NodeID, pull.StreamID)
		putReq, _ := http.NewRequest(http.MethodPut, putURL, pr)
		putReq.Header.Set("Authorization", "Bearer "+nodeToken)
		putReq.Header.Set("Content-Type", "application/octet-stream")
		putResp, err := http.DefaultClient.Do(putReq)
		if err != nil {
			chunkedPutStatus <- 0
			_ = pr.Close()
			return
		}
		_, _ = io.Copy(io.Discard, putResp.Body)
		putResp.Body.Close()
		_ = pr.Close()
		chunkedPutStatus <- putResp.StatusCode
	}()

	reqChunked, _ := http.NewRequest(http.MethodGet, srv.URL+"/v1/nodes/node-cap/files/raw?path=chunked_big.bin", nil)
	reqChunked.Header.Set("Authorization", "Bearer "+clientToken)
	respChunked, err := http.DefaultClient.Do(reqChunked)
	if err != nil {
		t.Fatalf("chunked oversize GET start error = %v", err)
	}
	gotChunked, readErr := io.ReadAll(respChunked.Body)
	respChunked.Body.Close()
	if readErr == nil {
		t.Fatalf("chunked oversize GET expected stream abort error, got clean EOF (%d bytes)", len(gotChunked))
	}
	if int64(len(gotChunked)) > testLimit {
		t.Fatalf("chunked oversize GET leaked %d bytes (> limit %d)", len(gotChunked), testLimit)
	}
	if st := <-chunkedPutStatus; st != http.StatusRequestEntityTooLarge {
		t.Fatalf("chunked oversize PUT status = %d, want 413", st)
	}
	waitForActiveStreams(t, h, 0)
}
