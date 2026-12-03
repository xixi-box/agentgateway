package remotehttp_test

import (
	"testing"

	"github.com/stretchr/testify/require"
	certificatesv1 "k8s.io/api/certificates/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	gwv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/agentgateway/agentgateway/controller/api/v1alpha1/agentgateway"
	"github.com/agentgateway/agentgateway/controller/pkg/agentgateway/remotehttp"
	"github.com/agentgateway/agentgateway/controller/pkg/agentgateway/testutils"
	"github.com/agentgateway/agentgateway/controller/pkg/wellknown"
)

func TestResolveClusterTrustBundleCA(t *testing.T) {
	const namespace = "default"
	const bundleName = "corporate-roots"
	trustBundle := testCAPEM(t)
	ctb := &certificatesv1.ClusterTrustBundle{
		ObjectMeta: metav1.ObjectMeta{Name: bundleName},
		Spec:       certificatesv1.ClusterTrustBundleSpec{TrustBundle: string(trustBundle)},
	}

	tests := []struct {
		name       string
		inputs     []any
		backendRef gwv1.BackendObjectReference
	}{
		{
			name: "AgentgatewayBackend inline TLS",
			inputs: []any{
				ctb,
				&agentgateway.AgentgatewayBackend{
					Name: "idp", Namespace: namespace,
					Spec: agentgateway.AgentgatewayBackendSpec{
						Static: &agentgateway.StaticBackend{Host: "idp.example.com", Port: 8443},
						Policies: &agentgateway.BackendFull{
							TLS: &agentgateway.BackendTLS{CACertificateRefs: []agentgateway.LocalCACertificateRef{{
								Name: bundleName, Kind: "ClusterTrustBundle",
							}}},
						},
					},
				},
			},
			backendRef: gwv1.BackendObjectReference{
				Group: new(gwv1.Group(wellknown.AgentgatewayBackendGVK.Group)),
				Kind:  new(gwv1.Kind(wellknown.AgentgatewayBackendGVK.Kind)),
				Name:  "idp",
			},
		},
		{
			name: "BackendTLSPolicy CA reference",
			inputs: []any{
				ctb,
				testService([]corev1.ServicePort{{Name: "https", Port: 8443}}),
				&gwv1.BackendTLSPolicy{
					Name: "idp-tls", Namespace: namespace,
					Spec: gwv1.BackendTLSPolicySpec{
						TargetRefs: []gwv1.LocalPolicyTargetReferenceWithSectionName{{
							Group: gwv1.Group(""), Kind: gwv1.Kind("Service"), Name: "oauth2-discovery",
						}},
						Validation: gwv1.BackendTLSPolicyValidation{
							Hostname: gwv1.PreciseHostname("oauth2-discovery.default.svc.cluster.local"),
							CACertificateRefs: []gwv1.LocalObjectReference{{
								Group: gwv1.Group(wellknown.ClusterTrustBundleGVK.Group),
								Kind:  gwv1.Kind(wellknown.ClusterTrustBundleGVK.Kind),
								Name:  bundleName,
							}},
						},
					},
				},
			},
			backendRef: gwv1.BackendObjectReference{
				Name: "oauth2-discovery",
				Kind: new(gwv1.Kind("Service")),
				Port: port(8443),
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := testutils.BuildMockPolicyContext(t, tt.inputs)
			resolved, err := testutils.BuildRemoteHTTPResolver(ctx.Collections).Resolve(ctx.Krt, remotehttp.ResolveInput{
				ParentName:       "test",
				DefaultNamespace: namespace,
				BackendRef:       &tt.backendRef,
				Path:             "/",
			})
			require.NoError(t, err)
			require.NotNil(t, resolved.TLSConfig)
			require.NotEmpty(t, resolved.Target.Transport.CABundleHash)
			require.NotNil(t, resolved.TLSConfig.RootCAs)
		})
	}
}
