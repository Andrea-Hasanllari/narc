package conns

import "testing"

func TestByAppJoinsPids(t *testing.T) {
	socks := []Socket{
		{Process: "spotify", PID: 1329, State: "ESTABLISHED", RemoteAddr: "a", Unit: "app.scope"},
		{Process: "spotify", PID: 1066, State: "ESTABLISHED", RemoteAddr: "b", Unit: "app.scope"},
		{Process: "spotify", PID: 1329, State: "ESTABLISHED", RemoteAddr: "a", Flags: []string{"zero-window"}, Unit: "app.scope"},
		{Process: "claude", PID: 3511, State: "ESTABLISHED"},
		{Process: "claude", PID: 3511, State: "ESTABLISHED"},
		{Process: "claude", PID: 70180, State: "ESTABLISHED"},
		{Process: "claude", PID: 70180, State: "ESTABLISHED"},
		{State: "TIME_WAIT"},
	}
	apps := ByApp(socks)
	if len(apps) != 3 {
		t.Fatalf("got %d apps, want spotify, claude, unowned: %+v", len(apps), apps)
	}
	sp := apps[0]
	if sp.Name != "spotify" || sp.Total != 3 || sp.Flagged != 1 || len(sp.PIDs) != 2 || sp.PIDs[0] != 1066 {
		t.Errorf("flagged spotify not first and whole: %+v", sp)
	}
	if sp.Unit != "app.scope" || sp.Peers["a"] != 2 {
		t.Errorf("unit or peers lost: %+v", sp)
	}
	if apps[1].Name != "claude" || apps[1].Total != 4 || len(apps[1].PIDs) != 2 {
		t.Errorf("claude not joined: %+v", apps[1])
	}
	if apps[2].Name != "" || apps[2].PIDs != nil {
		t.Errorf("unowned sockets not last: %+v", apps[2])
	}
}
