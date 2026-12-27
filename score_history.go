package clavex

import (
	"context"
	"fmt"
	"time"
)

// ScoreHistoryPoint records a persisted snapshot. Live metrics may differ.
type ScoreHistoryPoint struct {
	Score      int            `json:"score"`
	Components map[string]any `json:"components,omitempty"`
	ComputedAt time.Time      `json:"computed_at"`
}
type ScoreHistoryReport struct {
	OrgID  string              `json:"org_id"`
	Count  int                 `json:"count"`
	Points []ScoreHistoryPoint `json:"points"`
}

// ScoreHistoryReport reads the history envelope. ScoreHistory retains its legacy array contract.
func (s *ComplianceService) ScoreHistoryReport(ctx context.Context, orgID string) (*ScoreHistoryReport, error) {
	var wire struct {
		OrgID  string `json:"org_id"`
		Count  *int   `json:"count"`
		Points []struct {
			Score      *int           `json:"score"`
			Components map[string]any `json:"components"`
			ComputedAt time.Time      `json:"computed_at"`
		} `json:"points"`
	}
	if err := s.c.get(ctx, orgPath(orgID, "/compliance/score/history"), &wire); err != nil {
		return nil, err
	}
	if wire.OrgID != orgID || wire.Count == nil || wire.Points == nil || *wire.Count != len(wire.Points) {
		return nil, fmt.Errorf("invalid score history envelope")
	}
	out := &ScoreHistoryReport{OrgID: orgID, Count: *wire.Count, Points: make([]ScoreHistoryPoint, 0, *wire.Count)}
	for _, p := range wire.Points {
		if p.Score == nil || p.ComputedAt.IsZero() {
			return nil, fmt.Errorf("invalid score history point")
		}
		out.Points = append(out.Points, ScoreHistoryPoint{Score: *p.Score, ComputedAt: p.ComputedAt, Components: p.Components})
	}
	return out, nil
}
