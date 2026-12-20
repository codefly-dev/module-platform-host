//go:build meshproof && !pure

package business

// VerifyMeshMethodForTest exposes the same admission as the waypoint to the
// external integration test without exporting an identity-bearing service API.
var VerifyMeshMethodForTest = (*Service).verifiedMeshMethod
