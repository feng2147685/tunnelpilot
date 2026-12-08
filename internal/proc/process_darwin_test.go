package proc

import (
	"testing"
	"time"
)

// TestNegativeLookupExpires 验证失败端口缓存到期后会重新查询，不会永久屏蔽应用识别。
func TestNegativeLookupExpires(t *testing.T) {
	r := NewResolver(time.Millisecond)
	old := time.Now().Add(-time.Hour)
	r.negative[0] = old
	r.Lookup(0, false)
	if missedAt := r.negative[0]; !missedAt.After(old) && !r.cache[0].ResolvedAt.After(old) {
		t.Fatal("失败缓存未到期重试")
	}
}
