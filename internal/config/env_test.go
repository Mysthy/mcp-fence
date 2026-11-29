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
