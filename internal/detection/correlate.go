package detection

import (
	"fmt"
	"sort"
	"time"
)

type Event struct {
	ID string
	ProjectID string
	AssetID string
	Source string
	Type string
	Actor string
	Resource string
	At time.Time
	EvidenceID string
}

type Baseline struct {
	ExpectedCount float64
	DeviationFactor float64
	SampleCount int
	Window time.Duration
}

type Finding struct {
	ID string
	ProjectID string
	AssetID string
	RuleID string
	Title string
	Rationale string
	Confidence string
	FirstSeen time.Time
	LastSeen time.Time
	EventIDs []string
	EvidenceIDs []string
}

func Correlate(events []Event, baselines map[string]Baseline) []Finding {
	ordered := append([]Event(nil), events...)
	sort.Slice(ordered, func(i,j int) bool { if ordered[i].At.Equal(ordered[j].At) { return ordered[i].ID < ordered[j].ID }; return ordered[i].At.Before(ordered[j].At) })
	var out []Finding
	// A baseline is usable only after a meaningful sample exists. Without one,
	// the engine uses a conservative fixed threshold and labels confidence low.
	groups := map[string][]Event{}
	for _, e := range ordered {
		if e.Actor == "" { continue }
		key := e.ProjectID+"|"+e.AssetID+"|"+e.Actor+"|"+e.Type
		groups[key] = append(groups[key],e)
	}
	keys := make([]string, 0, len(groups))
\tfor key := range groups { keys = append(keys, key) }
\tsort.Strings(keys)
\tfor _, key := range keys {
\t\tgroup := groups[key]
		if len(group) < 10 { continue }
		window := time.Minute
		base, has := baselines[group[0].ProjectID+"|"+group[0].AssetID+"|"+group[0].Type]
		threshold := 10.0
		confidence := "low"
		if has && base.SampleCount >= 30 && base.Window > 0 {
			window = base.Window
			factor := base.DeviationFactor
			if factor < 1 { factor = 3 }
			threshold = base.ExpectedCount*factor
			if threshold < 10 { threshold = 10 }
			confidence = "medium"
		}
		for start:=0; start<len(group); start++ {
			end:=start
			for end<len(group) && group[end].At.Sub(group[start].At)<=window { end++ }
			if float64(end-start) >= threshold {
				chunk:=group[start:end]
				out=append(out,makeFinding(chunk,"agentic.activity_burst","Unusual event burst",
					fmt.Sprintf("%d events of type %q from one actor occurred within %s; threshold %.0f. This is an anomaly signal, not proof of malicious activity.",len(chunk),chunk[0].Type,window,threshold),confidence))
				break
			}
		}
		_ = key
	}
	// Correlate a permission change followed by access to a resource by the
	// same actor. The engine records the chain; it does not infer intent.
	for i, e := range ordered {
		if e.Type != "identity.permission_changed" || e.Actor == "" { continue }
		for j:=i+1;j<len(ordered) && ordered[j].At.Sub(e.At)<=5*time.Minute;j++ {
			n:=ordered[j]
			if n.ProjectID==e.ProjectID && n.AssetID==e.AssetID && n.Actor==e.Actor && n.Type=="resource.access" {
				out=append(out,makeFinding([]Event{e,n},"identity.change_then_access","Permission change followed by resource access",
					"An identity permission-change event was followed by a resource-access event for the same actor within five minutes. Review the authorization context and source evidence.", "medium"))
				break
			}
		}
	}
	return out
}

func makeFinding(events []Event, rule, title, rationale, confidence string) Finding {
	ids:=make([]string,0,len(events)); evidence:=[]string{}
	seen:=map[string]bool{}
	for _,e:=range events { ids=append(ids,e.ID); if e.EvidenceID!=""&&!seen[e.EvidenceID] { seen[e.EvidenceID]=true; evidence=append(evidence,e.EvidenceID) } }
	return Finding{ID:rule+"-"+events[0].ID,ProjectID:events[0].ProjectID,AssetID:events[0].AssetID,RuleID:rule,Title:title,Rationale:rationale,Confidence:confidence,FirstSeen:events[0].At,LastSeen:events[len(events)-1].At,EventIDs:ids,EvidenceIDs:evidence}
}
