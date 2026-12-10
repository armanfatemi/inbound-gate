package jsonpath

import (
	"encoding/json"
	"fmt"
	"reflect"
	"testing"
	"time"
)

func doc(t *testing.T, s string) any {
	t.Helper()
	var v any
	if err := json.Unmarshal([]byte(s), &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestFind(t *testing.T) {
	d := doc(t, `{"ticket":{"subject":"Hi","tags":["a","b"]},"comments":[{"body":"one"},{"body":"two"},{"x":1}],"odd.key":{"v":3}}`)
	cases := []struct {
		path string
		want []Match
	}{
		{"ticket.subject", []Match{{"ticket.subject", "Hi"}}},
		{"ticket.tags[1]", []Match{{"ticket.tags[1]", "b"}}},
		{"comments[*].body", []Match{{"comments[0].body", "one"}, {"comments[1].body", "two"}}},
		{`["odd.key"].v`, []Match{{`["odd.key"].v`, float64(3)}}},
		{"ticket.missing", nil},
		{"ticket.subject.deeper", nil},
		{"ticket.tags[9]", nil},
		{"ticket[*]", nil},
		{"ticket[0]", nil},
	}
	for _, c := range cases {
		p, err := Compile(c.path)
		if err != nil {
			t.Fatalf("%s: %v", c.path, err)
		}
		if got := p.Find(d); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: got %v want %v", c.path, got, c.want)
		}
		if p.String() != c.path {
			t.Error("String should return the source")
		}
	}
	v, ok := MustCompile("comments[*].body").First(d)
	if !ok || v != "one" {
		t.Fatal("First wrong")
	}
	if _, ok := MustCompile("nope").First(d); ok {
		t.Fatal("First on missing should be false")
	}
}

func TestCompileErrors(t *testing.T) {
	for _, bad := range []string{"", " ", ".a", "a.", "a..b", "a[", "a[x]", "a[-1]"} {
		if _, err := Compile(bad); err == nil {
			t.Errorf("%q should fail", bad)
		}
	}
	defer func() {
		if recover() == nil {
			t.Fatal("MustCompile should panic")
		}
	}()
	MustCompile("")
}

func TestLeavesSortedAndComplete(t *testing.T) {
	d := doc(t, `{"b":1,"a":{"z":[true,null],"y":"s"},"c.d":"e"}`)
	var got []string
	Leaves(d, func(p string, v any) { got = append(got, p) })
	want := []string{"a.y", "a.z[0]", "a.z[1]", "b", `["c.d"]`}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
}

func TestGeneralize(t *testing.T) {
	cases := map[string]string{
		"comments[3].body": "comments[*].body",
		"a[0][12].b":       "a[*][*].b",
		`x["k"].y`:         `x["k"].y`,
		"plain":            "plain",
		"broken[":          "broken[",
	}
	for in, want := range cases {
		if got := Generalize(in); got != want {
			t.Errorf("%s: got %s want %s", in, got, want)
		}
	}
}

func TestLeavesManyKeysIsFast(t *testing.T) {
	m := map[string]any{}
	for i := 0; i < 80_000; i++ {
		m[fmt.Sprintf("k%06d", 80_000-i)] = "v"
	}
	start := time.Now()
	n := 0
	Leaves(m, func(string, any) { n++ })
	if n != 80_000 || time.Since(start) > time.Second {
		t.Fatalf("%d leaves in %v", n, time.Since(start))
	}
}
