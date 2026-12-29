/*
Copyright 2024.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package controller

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/scheme"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	alpha1v1 "github.com/linode/cloud-firewall-controller/api/alpha1v1"
	internal "github.com/linode/cloud-firewall-controller/internal/types"
	lgo "github.com/linode/linodego"
)

const (
	getFirewallRequest = "GET /v4/networking/firewalls/7"
	listDevicesRequest = "GET /v4/networking/firewalls/7/devices"
	addDeviceRequest   = "POST /v4/networking/firewalls/7/devices"
)

// fakeLinodeAPI serves the requests that a reconcile sends for firewall 7. An
// instance that is already a device cannot be added again, and a device id is
// not the id of the instance.
type fakeLinodeAPI struct {
	sync.Mutex
	rules    lgo.FirewallRuleSet
	devices  []lgo.FirewallDevice
	failList bool     // the device list fails with a 500
	failAdd  []int    // instance ids whose add fails with a 500
	requests []string // "METHOD path" of every request, in order
}

func (f *fakeLinodeAPI) attach(entityType lgo.FirewallDeviceType, entityIDs ...int) {
	for _, id := range entityIDs {
		f.devices = append(f.devices, lgo.FirewallDevice{
			ID:     5000 + len(f.devices),
			Entity: lgo.FirewallDeviceEntity{ID: id, Type: entityType},
		})
	}
}

// instances returns the ids of the attached instances.
func (f *fakeLinodeAPI) instances() []int {
	f.Lock()
	defer f.Unlock()
	ids := []int{}
	for _, device := range f.devices {
		if device.Entity.Type == lgo.FirewallDeviceLinode {
			ids = append(ids, device.Entity.ID)
		}
	}
	return ids
}

func (f *fakeLinodeAPI) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	defer GinkgoRecover()
	f.Lock()
	defer f.Unlock()

	reply := func(code int, body any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		Expect(json.NewEncoder(w).Encode(body)).To(Succeed())
	}
	fail := func(code int, reason string) {
		reply(code, lgo.APIError{Errors: []lgo.APIErrorReason{{Reason: reason}}})
	}

	request := req.Method + " " + req.URL.Path
	f.requests = append(f.requests, request)
	switch request {
	case getFirewallRequest:
		reply(http.StatusOK, lgo.Firewall{ID: 7, Rules: f.rules})
	case listDevicesRequest:
		if f.failList {
			fail(http.StatusInternalServerError, "internal error")
			return
		}
		reply(http.StatusOK, map[string]any{"data": f.devices, "page": 1, "pages": 1, "results": len(f.devices)})
	case addDeviceRequest:
		var opts lgo.FirewallDeviceCreateOptions
		Expect(json.NewDecoder(req.Body).Decode(&opts)).To(Succeed())
		if slices.Contains(f.failAdd, opts.ID) {
			fail(http.StatusInternalServerError, "internal error")
			return
		}
		if slices.ContainsFunc(f.devices, func(d lgo.FirewallDevice) bool {
			return d.Entity.Type == opts.Type && d.Entity.ID == opts.ID
		}) {
			fail(http.StatusBadRequest, "the instance is already a device of the firewall")
			return
		}
		f.attach(opts.Type, opts.ID)
		reply(http.StatusOK, f.devices[len(f.devices)-1])
	default:
		Fail("unexpected Linode API request: " + request)
	}
}

var _ = Describe("Adding nodes to an existing firewall", func() {
	var (
		key   = client.ObjectKey{Namespace: "kube-system", Name: "primary"}
		creds = internal.LinodeApiOptions{Credentials: "linode", CredentialsNs: key.Namespace}
		api   *fakeLinodeAPI
		cli   client.WithWatch
		// staleRead, when set, is returned by the next read of the CloudFirewall.
		staleRead *alpha1v1.CloudFirewall
	)

	BeforeEach(func() {
		staleRead = nil
		rules, err := toLinodeFirewallRuleset(effectiveRulesetSpec(alpha1v1.CloudFirewallSpec{}))
		Expect(err).NotTo(HaveOccurred())
		api = &fakeLinodeAPI{rules: rules}
		server := httptest.NewServer(api)
		DeferCleanup(server.Close)
		GinkgoT().Setenv(lgo.APIHostVar, server.URL)
	})

	// The fake client lists Nodes by name, so they are listed in the order of their instance ids.
	node := func(instance int) *corev1.Node {
		return &corev1.Node{
			ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("lke1-%d", instance)},
			Spec:       corev1.NodeSpec{ProviderID: fmt.Sprintf("linode://%d", instance)},
		}
	}

	// setup stores a CloudFirewall that records the given node ids, and one Node per instance.
	setup := func(recorded []int, instances ...int) {
		GinkgoHelper()
		isController := true
		objs := []client.Object{
			&corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{Name: creds.Credentials, Namespace: creds.CredentialsNs},
				Data:       map[string][]byte{"token": []byte("test-token")},
			},
			&alpha1v1.CloudFirewall{
				ObjectMeta: metav1.ObjectMeta{
					Name:       key.Name,
					Namespace:  key.Namespace,
					Finalizers: []string{"cloudfirewalls.networking.linode.com/finalizer"},
					OwnerReferences: []metav1.OwnerReference{{
						APIVersion: "apps/v1",
						Kind:       "Deployment",
						Name:       "cloud-firewall-controller",
						UID:        "test-uid",
						Controller: &isController,
					}},
				},
				Status: alpha1v1.CloudFirewallStatus{ID: "7", Nodes: recorded},
			},
		}
		cli = fake.NewClientBuilder().WithScheme(scheme.Scheme).WithObjects(objs...).
			WithStatusSubresource(&alpha1v1.CloudFirewall{}).
			WithInterceptorFuncs(interceptor.Funcs{
				Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
					if cf, ok := obj.(*alpha1v1.CloudFirewall); ok && staleRead != nil {
						staleRead.DeepCopyInto(cf)
						staleRead = nil
						return nil
					}
					return c.Get(ctx, key, obj, opts...)
				},
			}).Build()
		for _, instance := range instances {
			Expect(cli.Create(context.Background(), node(instance))).To(Succeed())
		}
	}

	stored := func() *alpha1v1.CloudFirewall {
		GinkgoHelper()
		cf := &alpha1v1.CloudFirewall{}
		Expect(cli.Get(context.Background(), key, cf)).To(Succeed())
		return cf
	}

	reconcileOnce := func() error {
		r := &CloudFirewallReconciler{
			Client:    cli,
			APIReader: cli,
			Scheme:    scheme.Scheme,
			ClusterID: "1",
			lApiOpts:  creds,
		}
		_, err := r.Reconcile(context.Background(), ctrl.Request{NamespacedName: key})
		return err
	}

	It("records a node that was attached in a run with a stale read", func() {
		setup(nil, 102)
		older := stored()
		Expect(reconcileOnce()).To(Succeed())
		Expect(stored().Status.Nodes).To(Equal([]int{102}))

		By("attaching node 101 in a run that reads the object from before the last status write")
		Expect(cli.Create(context.Background(), node(101))).To(Succeed())
		staleRead = older
		Expect(reconcileOnce()).To(MatchError(ContainSubstring("CloudFirewall status update failed")))
		Expect(api.instances()).To(ConsistOf(101, 102))

		By("reconciling again after the minimum update duration")
		cf := stored()
		cf.Status.LastUpdate = metav1.Time{}
		Expect(cli.Status().Update(context.Background(), cf)).To(Succeed())
		Expect(reconcileOnce()).To(Succeed())
		Expect(stored().Status.Nodes).To(ConsistOf(101, 102))
	})

	It("records an attached node without adding it again", func() {
		api.attach(lgo.FirewallDeviceLinode, 101, 102)
		setup([]int{101}, 101, 102)

		Expect(reconcileOnce()).To(Succeed())
		Expect(stored().Status.Nodes).To(ConsistOf(101, 102))
		Expect(api.requests).NotTo(ContainElement(addDeviceRequest))
	})

	It("records several attached nodes and attaches the new ones between them", func() {
		api.attach(lgo.FirewallDeviceLinode, 101, 103, 105)
		setup(nil, 101, 102, 103, 104, 105)

		Expect(reconcileOnce()).To(Succeed())
		Expect(api.instances()).To(ConsistOf(101, 102, 103, 104, 105))
		Expect(stored().Status.Nodes).To(ConsistOf(101, 102, 103, 104, 105))
	})

	It("attaches and records the other nodes when one add fails", func() {
		api.failAdd = []int{101}
		setup(nil, 101, 102, 103)

		Expect(reconcileOnce()).To(MatchError("failed to add device (101) to firewall (7) - [500] internal error"))
		Expect(api.instances()).To(ConsistOf(102, 103))
		Expect(stored().Status.Nodes).To(ConsistOf(102, 103))
	})

	It("returns every failed add in one error", func() {
		api.failAdd = []int{101, 103}
		setup(nil, 101, 102, 103)

		Expect(reconcileOnce()).To(MatchError(And(
			ContainSubstring("failed to add device (101)"),
			ContainSubstring("failed to add device (103)"),
		)))
		Expect(stored().Status.Nodes).To(ConsistOf(102))
	})

	It("adds nothing and keeps the status when the device list fails", func() {
		api.failList = true
		api.attach(lgo.FirewallDeviceLinode, 101)
		setup([]int{101}, 101, 102)
		before := stored()

		Expect(reconcileOnce()).To(MatchError(ContainSubstring("internal error")))
		Expect(api.requests).NotTo(ContainElement(addDeviceRequest))
		Expect(stored()).To(Equal(before))
	})

	It("attaches a recorded node that is not a device", func() {
		setup([]int{101}, 101)

		Expect(reconcileOnce()).To(Succeed())
		Expect(api.instances()).To(ConsistOf(101))
		Expect(stored().Status.Nodes).To(Equal([]int{101}))
	})

	It("does not take a NodeBalancer with the same id for the node", func() {
		api.attach(lgo.FirewallDeviceNodeBalancer, 101)
		setup(nil, 101)

		Expect(reconcileOnce()).To(Succeed())
		Expect(api.instances()).To(ConsistOf(101))
		Expect(stored().Status.Nodes).To(ConsistOf(101))
	})

	It("lists the devices once and does not write the status when nothing changed", func() {
		api.attach(lgo.FirewallDeviceLinode, 101, 102)
		setup([]int{102, 101}, 101, 102)
		before := stored()

		Expect(reconcileOnce()).To(Succeed())
		Expect(stored()).To(Equal(before))
		Expect(api.requests).To(Equal([]string{getFirewallRequest, listDevicesRequest}))
	})
})
