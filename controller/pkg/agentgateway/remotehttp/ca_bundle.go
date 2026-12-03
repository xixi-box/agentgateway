package remotehttp

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"fmt"

	"istio.io/istio/pkg/kube/krt"
	certificatesv1 "k8s.io/api/certificates/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	gwv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/agentgateway/agentgateway/controller/api/v1alpha1/agentgateway"
	"github.com/agentgateway/agentgateway/controller/pkg/agentgateway/cacert"
	"github.com/agentgateway/agentgateway/controller/pkg/wellknown"
)

func caBundleFromBackendTLSRefs(
	krtctx krt.HandlerContext,
	cfgmaps krt.Collection[*corev1.ConfigMap],
	secrets krt.Collection[*corev1.Secret],
	clusterTrustBundles krt.Collection[*certificatesv1.ClusterTrustBundle],
	namespace string,
	refs []agentgateway.LocalCACertificateRef,
) (*x509.CertPool, string, error) {
	return caBundleFromRefs(krtctx, cfgmaps, secrets, clusterTrustBundles, namespace, refs)
}

func caBundleFromGatewayRefs(
	krtctx krt.HandlerContext,
	cfgmaps krt.Collection[*corev1.ConfigMap],
	secrets krt.Collection[*corev1.Secret],
	clusterTrustBundles krt.Collection[*certificatesv1.ClusterTrustBundle],
	namespace string,
	refs []gwv1.LocalObjectReference,
) (*x509.CertPool, string, error) {
	localRefs := make([]agentgateway.LocalCACertificateRef, 0, len(refs))
	for _, ref := range refs {
		kind, err := gatewayCARefKind(ref)
		if err != nil {
			return nil, "", err
		}
		localRefs = append(localRefs, agentgateway.LocalCACertificateRef{Name: ref.Name, Kind: kind})
	}
	return caBundleFromRefs(krtctx, cfgmaps, secrets, clusterTrustBundles, namespace, localRefs)
}

func gatewayCARefKind(ref gwv1.LocalObjectReference) (string, error) {
	kind := string(ref.Kind)
	if kind == "" {
		kind = wellknown.ConfigMapGVK.Kind
	}
	switch (schema.GroupKind{Group: string(ref.Group), Kind: kind}) {
	case wellknown.ConfigMapGVK.GroupKind():
		return "ConfigMap", nil
	case wellknown.SecretGVK.GroupKind():
		return "Secret", nil
	case wellknown.ClusterTrustBundleGVK.GroupKind():
		return "ClusterTrustBundle", nil
	default:
		return "", fmt.Errorf("unsupported CA certificate reference kind %q", ref.Kind)
	}
}

func caBundleFromRefs(
	krtctx krt.HandlerContext,
	cfgmaps krt.Collection[*corev1.ConfigMap],
	secrets krt.Collection[*corev1.Secret],
	clusterTrustBundles krt.Collection[*certificatesv1.ClusterTrustBundle],
	namespace string,
	refs []agentgateway.LocalCACertificateRef,
) (*x509.CertPool, string, error) {
	certPool := x509.NewCertPool()
	h := sha256.New()

	for _, ref := range refs {
		caCRT, err := cacert.Resolve(krtctx, cfgmaps, secrets, clusterTrustBundles, namespace, ref)
		if err != nil {
			return nil, "", err
		}
		nn := types.NamespacedName{Name: string(ref.Name), Namespace: namespace}
		if !certPool.AppendCertsFromPEM([]byte(caCRT)) {
			return nil, "", fmt.Errorf("error appending CA cert from %s %s", cacert.Kind(ref.Kind), nn)
		}
		_, _ = h.Write([]byte(cacert.Kind(ref.Kind)))
		_, _ = h.Write([]byte{0})
		_, _ = h.Write([]byte(nn.String()))
		_, _ = h.Write([]byte{0})
		_, _ = h.Write([]byte(cacert.Key(ref)))
		_, _ = h.Write([]byte{0})
		_, _ = h.Write([]byte(caCRT))
		_, _ = h.Write([]byte{0})
	}

	return certPool, hex.EncodeToString(h.Sum(nil)), nil
}
