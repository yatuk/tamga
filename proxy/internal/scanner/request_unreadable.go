package scanner

// A request body the proxy could not read: it has content, and no scanner
// saw any text in it. The finding says why and carries nothing of the body:
// no match, no position. It is made by the handler when the policy sets
// scan.unreadable_request (policy/request_unreadable.go), and that setting
// decides about it.
const (
	RequestUnreadableType = "request_unreadable"

	// RequestProtoUnparsed is a body sent as protobuf (application/proto,
	// Connect, gRPC) that does not parse as protobuf, or a compressed message
	// in it that is not valid gzip.
	RequestProtoUnparsed = "proto_unparsed"
	// RequestBinary is a body that is not JSON, not protobuf and not a
	// multipart upload, and whose bytes are mostly not printable UTF-8 text:
	// less than 70% of its first 64 KiB is.
	RequestBinary = "binary"
)

// RequestUnreadableCategories are the categories of a request_unreadable
// finding.
var RequestUnreadableCategories = []string{RequestProtoUnparsed, RequestBinary}
