package kit

import (
	"net/http"
	"strconv"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/grpcwire"
)

// isMessages tells whether an operation is one of a protobuf specification.
func (w *world) isMessages(op contract.ScopeOperation) bool {
	spec := w.folder.Specs[op.Spec]
	return spec != nil && spec.Format == contract.FormatProtobuf
}

// faultOf is the error that gRPC has for a fault.
func faultOf(f *contract.Fault) *statusError {
	if f.Code != "" {
		return &statusError{status: f.Status, code: f.Code, message: http.StatusText(f.Status)}
	}
	switch f.Kind {
	case contract.FaultRateLimit:
		wait := strconv.FormatFloat(duration(f.ResetIn).Seconds(), 'f', -1, 64) + "s"
		return &statusError{status: http.StatusTooManyRequests, message: "Quota exceeded", details: []Object{{"@type": detailType + "RetryInfo", "retryDelay": wait}}}
	case contract.FaultServerError:
		if f.Status != http.StatusInternalServerError && f.Status != http.StatusGatewayTimeout {
			return &statusError{status: http.StatusServiceUnavailable, message: "The service is currently unavailable"}
		}
	}
	return &statusError{status: grpcwire.CodeOf(f.Status).HTTP(), message: http.StatusText(f.Status)}
}
