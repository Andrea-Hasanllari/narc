package conns

import "strings"

import "testing"

// restartCommand decides what narc tells an operator to run. A wrong answer
// here is worse than no answer, so the cases that must return nothing are
// tested as carefully as the ones that must return a command.
func TestRestartCommand(t *testing.T) {
	cases := []struct {
		name       string
		path, unit string
		want       string
	}{
		{
			name: "system service",
			path: "/system.slice/nginx.service", unit: "nginx.service",
			want: "systemctl restart nginx.service",
		},
		{
			name: "system service under a slice",
			path: "/system.slice/system-cups.slice/cups.service", unit: "cups.service",
			want: "systemctl restart cups.service",
		},
		{
			name: "user service needs --user, or systemctl finds nothing",
			path: "/user.slice/user-1000.slice/user@1000.service/app.slice/narcleak.service",
			unit: "narcleak.service",
			want: "systemctl --user restart narcleak.service",
		},
		{
			name: "a scope was never started by systemd",
			path: "/user.slice/user-1000.slice/user@1000.service/app.slice/app-code-8686.scope",
			unit: "app-code-8686.scope",
			want: "",
		},
		{
			name: "the session manager is not the workload — restarting it logs the user out",
			path: "/user.slice/user-1000.slice/user@1000.service", unit: "user@1000.service",
			want: "",
		},
		{
			name: "no unit at all",
			path: "", unit: "",
			want: "",
		},
		{
			name: "a unit outside both slices is not something narc will name",
			path: "/machine.slice/foo.service", unit: "foo.service",
			want: "",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := restartCommand(tc.path, tc.unit); got != tc.want {
				t.Errorf("restartCommand(%q, %q) = %q, want %q", tc.path, tc.unit, got, tc.want)
			}
		})
	}
}

func TestRestartAdvice(t *testing.T) {
	// A named system service: the command comes first, kill is the fallback.
	got := restartAdvice(42, "nginx.service", "/system.slice/nginx.service")
	if !strings.HasPrefix(got, "systemctl restart nginx.service") || !strings.Contains(got, "kill 42") {
		t.Errorf("system service advice = %q", got)
	}
	// A known-but-unrestartable owner still names the owner, so the reader
	// knows narc identified it and chose not to suggest a restart.
	got = restartAdvice(42, "app-code-8686.scope", "/user.slice/app-code-8686.scope")
	if !strings.Contains(got, "app-code-8686.scope") || strings.Contains(got, "systemctl") {
		t.Errorf("scope advice = %q", got)
	}
	// Nothing known: the honest placeholder, which is now only reached here.
	got = restartAdvice(42, "", "")
	if !strings.Contains(got, "<svc>") {
		t.Errorf("unknown-owner advice = %q", got)
	}
}

func TestOwnerLabel(t *testing.T) {
	if got := ownerLabel("nginx", 7, "nginx.service"); got != "nginx(7) in nginx.service" {
		t.Errorf("got %q", got)
	}
	if got := ownerLabel("nginx", 7, ""); got != "nginx(7)" {
		t.Errorf("got %q", got)
	}
	// An unattributed socket has no comm; "(0)" would read as a real process.
	if got := ownerLabel("", 7, "cleanup.service"); got != "pid 7 in cleanup.service" {
		t.Errorf("got %q", got)
	}
}

// analyze must carry the unit from the sockets onto the report-level flag and
// the remedy, which is the whole point of collecting it.
func TestAnalyzeNamesTheUnit(t *testing.T) {
	r := &Report{}
	for i := 0; i < 12; i++ {
		r.Sockets = append(r.Sockets, Socket{
			Proto: "tcp", State: "CLOSE_WAIT", PID: 99, Process: "python3",
			Unit: "narcleak.service", cgroupPath: "/system.slice/narcleak.service",
		})
	}
	r.analyze(DefaultOptions())

	if len(r.Pressure) != 1 {
		t.Fatalf("got %d pressure entries, want 1", len(r.Pressure))
	}
	if !strings.Contains(r.Pressure[0].Remedy, "systemctl restart narcleak.service") {
		t.Errorf("pressure remedy = %q", r.Pressure[0].Remedy)
	}
	if len(r.Flags) != 1 || !strings.Contains(r.Flags[0], "narcleak.service") {
		t.Errorf("report flags = %v", r.Flags)
	}
	if !strings.Contains(r.Sockets[0].Remedy, "narcleak.service") {
		t.Errorf("socket remedy = %q", r.Sockets[0].Remedy)
	}
}

// Without a unit, the output must be exactly what it was before cgroups
// existed — the /proc fallback path still produces this.
func TestAnalyzeWithoutUnitKeepsGenericAdvice(t *testing.T) {
	r := &Report{}
	for i := 0; i < 12; i++ {
		r.Sockets = append(r.Sockets, Socket{
			Proto: "tcp", State: "CLOSE_WAIT", PID: 99, Process: "python3",
		})
	}
	r.analyze(DefaultOptions())
	if len(r.Pressure) != 1 {
		t.Fatalf("got %d pressure entries, want 1", len(r.Pressure))
	}
	if !strings.Contains(r.Pressure[0].Remedy, "<svc>") {
		t.Errorf("expected the generic placeholder, got %q", r.Pressure[0].Remedy)
	}
	if strings.Contains(r.Flags[0], " in ") {
		t.Errorf("flag names a unit it doesn't have: %q", r.Flags[0])
	}
}
