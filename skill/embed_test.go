package skill

import (
	"strings"
	"testing"
)

func TestEmbeddedSkillsCatalog(t *testing.T) {
	if err := MustVerify(); err != nil {
		t.Fatalf("MustVerify failed: %v", err)
	}

	items := Catalog()
	wantSlugs := []string{"droplane", "droplane-manage", "droplane-deploy"}
	if len(items) != len(wantSlugs) {
		t.Fatalf("expected %d skills, got %d", len(wantSlugs), len(items))
	}
	for i, slug := range wantSlugs {
		if items[i].Slug != slug {
			t.Fatalf("catalog[%d]: expected slug %q, got %q", i, slug, items[i].Slug)
		}
		if !strings.Contains(items[i].Content, "name: "+slug+"\n") {
			t.Fatalf("skill %q missing frontmatter name declaration", slug)
		}
		got, ok := Lookup(slug)
		if !ok || got.Content != items[i].Content {
			t.Fatalf("Lookup(%q) mismatch", slug)
		}
	}

	for _, bad := range []string{"", "unknown", "../go.mod", "droplane/SKILL.md"} {
		if _, ok := Lookup(bad); ok {
			t.Fatalf("expected Lookup(%q) to fail", bad)
		}
	}
}
