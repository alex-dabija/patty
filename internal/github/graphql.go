package github

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/google/go-github/v93/github"
)

// graphQLError is one entry of the errors a GraphQL response carries.
type graphQLError struct {
	Type    string `json:"type"`
	Message string `json:"message"`
}

// graphQL sends one GraphQL query and decodes its data into T, through call
// like every REST request, so an exhausted GraphQL limit is waited out too.
// GitHub answers a query over the limit with 200 and an error of type
// RATE_LIMITED rather than a 403, which is turned into the rate limit error
// call knows. An entry of type NOT_FOUND, a post deleted between listing it
// and asking for its history, leaves a null in the data and is no error.
func graphQL[T any](ctx context.Context, c *Client, query string, vars map[string]any) (T, error) {
	data, _, err := call(ctx, c, func() (T, *github.Response, error) {
		var out struct {
			Data   T              `json:"data"`
			Errors []graphQLError `json:"errors"`
		}
		req, err := c.gh.NewRequest(ctx, "POST", "graphql", map[string]any{"query": query, "variables": vars})
		if err != nil {
			return out.Data, nil, err
		}
		resp, err := c.gh.Do(req, &out)
		if err != nil {
			return out.Data, resp, err
		}
		return out.Data, resp, graphQLErrors(resp, out.Errors)
	})
	return data, err
}

func graphQLErrors(resp *github.Response, errs []graphQLError) error {
	var msgs []string
	for _, e := range errs {
		switch e.Type {
		case "NOT_FOUND":
			continue
		case "RATE_LIMITED":
			return &github.RateLimitError{Rate: resp.Rate, Response: resp.Response, Message: e.Message}
		}
		if !slices.Contains(msgs, e.Message) {
			msgs = append(msgs, e.Message)
		}
	}
	if len(msgs) == 0 {
		return nil
	}
	return fmt.Errorf("GraphQL: %s", strings.Join(msgs, "; "))
}

// errorSet collects the distinct errors of a long read, so a missing
// permission that fails every page is reported once.
type errorSet struct {
	errs []error
	seen []string
}

func (s *errorSet) add(err error) {
	if err == nil || slices.Contains(s.seen, err.Error()) {
		return
	}
	s.seen = append(s.seen, err.Error())
	s.errs = append(s.errs, err)
}

func (s *errorSet) err() error { return errors.Join(s.errs...) }
