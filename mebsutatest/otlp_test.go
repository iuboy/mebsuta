package mebsutatest

import (
	"testing"

	"github.com/stretchr/testify/require"
	commonpb "go.opentelemetry.io/proto/slim/otlp/common/v1"
)

// TestAttrValue_DistinguishesEmptyFromMissing（0.1.0-41 回归）:空字符串值
// 的属性此前与"键不存在"无法区分——AttrValue 对二者都返回 ok=false,
// 值为空串的属性断言不出来。
func TestAttrValue_DistinguishesEmptyFromMissing(t *testing.T) {
	attrs := []*commonpb.KeyValue{
		{Key: "empty", Value: &commonpb.AnyValue{Value: &commonpb.AnyValue_StringValue{StringValue: ""}}},
		{Key: "name", Value: &commonpb.AnyValue{Value: &commonpb.AnyValue_StringValue{StringValue: "svc"}}},
		{Key: "count", Value: &commonpb.AnyValue{Value: &commonpb.AnyValue_IntValue{IntValue: 3}}},
	}

	v, ok := AttrValue(attrs, "empty")
	require.True(t, ok, "an empty-string attribute exists and must be reported present")
	require.Equal(t, "", v)

	v, ok = AttrValue(attrs, "name")
	require.True(t, ok)
	require.Equal(t, "svc", v)

	_, ok = AttrValue(attrs, "count")
	require.False(t, ok, "non-string attributes are not string values")

	_, ok = AttrValue(attrs, "absent")
	require.False(t, ok, "missing key")
}
