package clavex

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

// DirectoryOptions uses the opaque next_cursor from a previous directory page.
type DirectoryOptions struct {
	Cursor string
	Limit  int
}

func directoryPage[T any](ctx context.Context, c *Client, path string, o DirectoryOptions, query string) (*Page[T], error) {
	q := url.Values{}
	if o.Cursor != "" {
		q.Set("after", o.Cursor)
	}
	if o.Limit < 0 {
		return nil, fmt.Errorf("negative page limit")
	}
	if o.Limit > 0 {
		q.Set("limit", strconv.Itoa(o.Limit))
	}
	if query != "" {
		q.Set("q", query)
	}
	if len(q) > 0 {
		path += "?" + q.Encode()
	}
	var response struct {
		Page[T]
		More     *bool             `json:"has_more"`
		ItemsRaw []json.RawMessage `json:"items"`
	}
	if err := c.get(ctx, path, &response); err != nil {
		return nil, err
	}
	p := response.Page
	if response.ItemsRaw == nil || response.More == nil || (*response.More && (strings.TrimSpace(p.NextCursor) == "" || p.NextCursor == o.Cursor)) {
		return nil, fmt.Errorf("invalid directory page")
	}
	p.HasMore = *response.More
	p.Items = make([]T, len(response.ItemsRaw))
	for i, raw := range response.ItemsRaw {
		var key struct {
			ID string `json:"id"`
		}
		if json.Unmarshal(raw, &key) != nil || strings.TrimSpace(key.ID) == "" {
			return nil, fmt.Errorf("invalid directory item")
		}
		if err := json.Unmarshal(raw, &p.Items[i]); err != nil {
			return nil, err
		}
	}
	return &p, nil
}

// ListPage returns one user page, optionally filtered by email or name.
func (s *UserService) ListPage(ctx context.Context, orgID string, o DirectoryOptions, query string) (*Page[User], error) {
	return directoryPage[User](ctx, s.c, orgPath(orgID, "/users"), o, query)
}

// ListPage returns one group page. Group filtering is not assumed.
func (s *GroupService) ListPage(ctx context.Context, orgID string, o DirectoryOptions) (*Page[Group], error) {
	return directoryPage[Group](ctx, s.c, orgPath(orgID, "/groups"), o, "")
}
