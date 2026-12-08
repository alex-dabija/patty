package source

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/teemow/patty/internal/github"
)

func TestResolveExclude(t *testing.T) {
	var paths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
		switch r.URL.Path {
		case "/users/acme":
			_, _ = w.Write([]byte(`{"login":"acme","type":"Organization"}`))
		case "/repos/acme/api":
			_, _ = w.Write([]byte(`{"full_name":"acme/api","size":1}`))
		case "/orgs/acme/repos":
			_, _ = w.Write([]byte(`[{"full_name":"acme/api","size":1},{"full_name":"acme/huge-assets","size":1},{"full_name":"acme/web","size":1}]`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	client := github.NewClientWithBaseURL(srv.URL)
	ctx := context.Background()

	targets, err := Resolve(ctx, client, []string{"acme"}, Options{Exclude: []string{"Acme/Huge-Assets"}})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, tg := range targets {
		got = append(got, tg.Display)
	}
	if strings.Join(got, " ") != "acme/api acme/web" {
		t.Fatalf("targets = %v, want acme/api acme/web", got)
	}

	// A repository named on the command line and excluded costs no API call.
	paths = nil
	targets, err = Resolve(ctx, client, []string{"acme/huge-assets", "acme/api"}, Options{Exclude: []string{"https://github.com/acme/huge-assets"}})
	if err != nil || len(targets) != 1 || targets[0].Display != "acme/api" || strings.Join(paths, " ") != "/repos/acme/api" {
		t.Fatalf("named and excluded: targets %v, err %v, API calls %v", targets, err, paths)
	}

	// Excluding every target is an error, not a scan of nothing that reports clean.
	if _, err := Resolve(ctx, client, []string{"acme/huge-assets"}, Options{Exclude: []string{"acme/huge-assets"}}); err == nil || !strings.Contains(err.Error(), "nothing to scan") {
		t.Fatalf("excluding every target must fail, got %v", err)
	}

	// A typo must not let the repository it meant to keep out back in.
	_, err = Resolve(ctx, client, []string{"acme"}, Options{Exclude: []string{"acme/huge-asests"}})
	if err == nil || !strings.Contains(err.Error(), "acme/huge-asests") {
		t.Fatalf("an unmatched exclusion must fail, got %v", err)
	}

	// An owner, not a repository, is refused before anything is listed.
	paths = nil
	if _, err := Resolve(ctx, client, []string{"acme"}, Options{Exclude: []string{"acme"}}); err == nil || len(paths) != 0 {
		t.Fatalf("a bare owner must be refused up front, got %v after %v", err, paths)
	}
}
