package gosnowflake

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// newCountingOCSPCacheServer serves the given entries in the OCSP cache server
// JSON format, counts requests, and holds each response until release is
// closed so that concurrent callers overlap.
func newCountingOCSPCacheServer(t *testing.T, entries map[string]*certCacheValue, status int) (srv *httptest.Server, hits *atomic.Int64, release chan struct{}) {
	t.Helper()
	body := make(map[string][]any, len(entries))
	for k, v := range entries {
		body[k] = []any{v.ts, v.ocspRespBase64}
	}
	payload, err := json.Marshal(body)
	assertNilF(t, err)
	hits = &atomic.Int64{}
	release = make(chan struct{})
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		<-release
		w.WriteHeader(status)
		if status == http.StatusOK {
			_, _ = w.Write(payload)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, hits, release
}

func newOcspValidatorForCacheServer(srv *httptest.Server) *ocspValidator {
	ov := newOcspValidator(&Config{OCSPFailOpen: OCSPFailOpenTrue})
	ov.cacheServerURL = srv.URL + "/" + cacheFileBaseName
	return ov
}

func withOCSPCacheServerMinDownloadInterval(t *testing.T, d time.Duration) {
	t.Helper()
	orig := ocspCacheServerMinDownloadInterval
	ocspCacheServerMinDownloadInterval = d
	t.Cleanup(func() { ocspCacheServerMinDownloadInterval = orig })
}

// When a chain certificate has no OCSP responder URL (e.g. GCS stage certs)
// it can never enter the cache, so every handshake used to download the whole
// cache server snapshot (dbt-labs/dbt#17571). Concurrent handshakes must share
// one in-flight download, and a recent successful download must not be
// repeated within the minimum interval.
func TestOCSPCacheServerConcurrentDownloadsAreCoalesced(t *testing.T) {
	ocspCacheServerEnabled = true
	resetOCSPCachesForTest(t)
	withOCSPCacheServerMinDownloadInterval(t, time.Hour)
	caKey, caCert := createCa(t, nil, nil, "Download Test CA", 0)
	entries := buildOCSPCacheEntries(t, caCert, caKey, 5)
	srv, hits, release := newCountingOCSPCacheServer(t, entries, http.StatusOK)
	ov := newOcspValidatorForCacheServer(srv)

	const callers = 32
	var wg sync.WaitGroup
	for i := 0; i < callers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ov.downloadOCSPCacheServer()
		}()
	}
	// Give the callers time to pile up behind the first request.
	time.Sleep(200 * time.Millisecond)
	close(release)
	wg.Wait()

	assertEqualE(t, hits.Load(), int64(1), "concurrent callers must share one download")
	assertEqualE(t, ocspResponseCacheLen(), len(entries), "downloaded entries are ingested")

	ov.downloadOCSPCacheServer()
	assertEqualE(t, hits.Load(), int64(1), "no re-download within the minimum interval")

	// A different cache server URL (e.g. another PrivateLink account) is tracked separately.
	srv2, hits2, release2 := newCountingOCSPCacheServer(t, entries, http.StatusOK)
	close(release2)
	newOcspValidatorForCacheServer(srv2).downloadOCSPCacheServer()
	assertEqualE(t, hits2.Load(), int64(1))

	// Clearing the caches (cache clearer) allows an immediate re-download so
	// the emptied cache is repopulated as before.
	clearOCSPCaches()
	ov.downloadOCSPCacheServer()
	assertEqualE(t, hits.Load(), int64(2), "clearing the caches resets the download interval")
	assertEqualE(t, ocspResponseCacheLen(), len(entries))
}

func TestOCSPCacheServerDownloadAfterIntervalElapses(t *testing.T) {
	ocspCacheServerEnabled = true
	resetOCSPCachesForTest(t)
	withOCSPCacheServerMinDownloadInterval(t, 0)
	srv, hits, release := newCountingOCSPCacheServer(t, nil, http.StatusOK)
	close(release)
	ov := newOcspValidatorForCacheServer(srv)

	ov.downloadOCSPCacheServer()
	ov.downloadOCSPCacheServer()
	assertEqualE(t, hits.Load(), int64(2), "with a zero interval every call downloads")
}

// A failed download does not start the interval: the next handshake retries.
func TestOCSPCacheServerFailedDownloadIsRetried(t *testing.T) {
	ocspCacheServerEnabled = true
	resetOCSPCachesForTest(t)
	withOCSPCacheServerMinDownloadInterval(t, time.Hour)
	srv, hits, release := newCountingOCSPCacheServer(t, nil, http.StatusNotFound)
	close(release)
	ov := newOcspValidatorForCacheServer(srv)

	ov.downloadOCSPCacheServer()
	first := hits.Load()
	assertTrueF(t, first >= 1)
	ov.downloadOCSPCacheServer()
	assertTrueE(t, hits.Load() > first, "a failed download must not suppress the next attempt")
}
