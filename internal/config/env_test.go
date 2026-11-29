package config

import (
	"reflect"
	"runtime"
	"testing"
)

func TestFilterEnv(t *testing.T) {
	for _, tc := range []struct {
		name  string
		env   []string
		allow []string
		unix  []string
		win   []string
	}{
		{
			name: "defaults preserve empty values and embedded equals",
			env:  []string{"PATH=a=b", "SYSTEMROOT=r", "TEMP=t", "TMP=t", "HOME=", "USERPROFILE=p", "NO=1"},
			unix: []string{"PATH=a=b", "SYSTEMROOT=r", "TEMP=t", "TMP=t", "HOME=", "USERPROFILE=p"},
			win:  []string{"PATH=a=b", "SYSTEMROOT=r", "TEMP=t", "TMP=t", "HOME=", "USERPROFILE=p"},
		},
		{
			name:  "platform case rules apply to defaults and exact grants",
			env:   []string{"Path=p", "Lang=en", "Aws_REGION=west", "api_token=t", "GITHUB_TOKEN=g"},
			allow: []string{"LANG", "AWS_REGION", "API_TOKEN"},
			unix:  []string{},
			win:   []string{"Path=p", "Lang=en", "Aws_REGION=west", "api_token=t"},
		},
		{
			name:  "wildcards and prefixes grant nothing",
			env:   []string{"AWS_REGION=a", "AWS_SECRET_ACCESS_KEY=b", "GITHUB_TOKEN=c", "CI_TOKEN=d", "DB_SECRET=e", "API_KEY=f", "OTHER=g"},
			allow: []string{"*", "AWS_*", "GITHUB", "*_TOKEN", "*_SECRET", "*_KEY", "OTH"},
			unix:  []string{},
			win:   []string{},
		},
		{
			name:  "each sensitive name can be individually granted",
			env:   []string{"AWS_REGION=a", "GITHUB_TOKEN=b", "CI_TOKEN=c", "DB_SECRET=d", "API_KEY=e", "OTHER_KEY=f"},
			allow: []string{"AWS_REGION", "GITHUB_TOKEN", "CI_TOKEN", "DB_SECRET", "API_KEY"},
			unix:  []string{"AWS_REGION=a", "GITHUB_TOKEN=b", "CI_TOKEN=c", "DB_SECRET=d", "API_KEY=e"},
			win:   []string{"AWS_REGION=a", "GITHUB_TOKEN=b", "CI_TOKEN=c", "DB_SECRET=d", "API_KEY=e"},
		},
		{
			name:  "malformed and empty names",
			env:   []string{"PATH", "=value", "=C:=drive", "HOME=bad\x00value"},
			allow: []string{""},
			unix:  []string{},
			win:   []string{},
		},
		{name: "empty result cannot inherit parent", unix: []string{}, win: []string{}},
		{
			name: "duplicate PATH keeps last in deterministic order",
			env:  []string{"PATH=/first", "HOME=/h", "PATH=/second", "PATH=/third"},
			unix: []string{"PATH=/third", "HOME=/h"},
			win:  []string{"PATH=/third", "HOME=/h"},
		},
		{
			name:  "windows deduplicates mixed case Path and PATH keeping last",
			env:   []string{"Path=C:\\old", "TEMP=C:\\t", "PATH=C:\\new"},
			allow: []string{"Path"},
			unix:  []string{"Path=C:\\old", "TEMP=C:\\t", "PATH=C:\\new"},
			win:   []string{"PATH=C:\\new", "TEMP=C:\\t"},
		},
		{
			name: "windows deduplicates implicit PATH when Path comes last",
			env:  []string{"PATH=C:\\old", "Path=C:\\new"},
			unix: []string{"PATH=C:\\old"},
			win:  []string{"Path=C:\\new"},
		},
		{
			name:  "duplicate allowlisted variables keep last",
			env:   []string{"LANG=en", "API_KEY=old", "api_key=new", "LANG=fr"},
			allow: []string{"LANG", "API_KEY"},
			unix:  []string{"LANG=fr", "API_KEY=old"},
			win:   []string{"LANG=fr", "api_key=new"},
		},
		{
			name: "non-ASCII confusable does not match implicit defaults",
			env:  []string{"\u017fYSTEMROOT=evil", "SYSTEMROOT=good"},
			unix: []string{"SYSTEMROOT=good"},
			win:  []string{"SYSTEMROOT=good"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := filterEnv(tc.env, tc.allow, false); !reflect.DeepEqual(got, tc.unix) {
				t.Errorf("Unix = %q, want %q", got, tc.unix)
			}
			if got := filterEnv(tc.env, tc.allow, true); !reflect.DeepEqual(got, tc.win) {
				t.Errorf("Windows = %q, want %q", got, tc.win)
			}
			want := tc.unix
			if runtime.GOOS == "windows" {
				want = tc.win
			}
			if got := FilterEnv(tc.env, tc.allow); !reflect.DeepEqual(got, want) {
				t.Errorf("FilterEnv() = %q, want %q", got, want)
			}
		})
	}
}

func TestFilterEnvDeterministic(t *testing.T) {
	env := []string{"PATH=/1", "HOME=/a", "TEMP=/t1", "Path=/2", "LANG=en", "PATH=/3", "TEMP=/t2", "LANG=fr"}
	allow := []string{"LANG"}
	wantUnix := []string{"PATH=/3", "HOME=/a", "TEMP=/t2", "LANG=fr"}
	wantWin := []string{"PATH=/3", "HOME=/a", "TEMP=/t2", "LANG=fr"}
	for range 50 {
		if got := filterEnv(env, allow, false); !reflect.DeepEqual(got, wantUnix) {
			t.Fatalf("Unix nondeterministic: %q, want %q", got, wantUnix)
		}
		if got := filterEnv(env, allow, true); !reflect.DeepEqual(got, wantWin) {
			t.Fatalf("Windows nondeterministic: %q, want %q", got, wantWin)
		}
	}
}
