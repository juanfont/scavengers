// Package jobspec builds the Job scav run submits. It is written to pass the
// cluster's admission rules for tenant Jobs.
package jobspec

import (
	"sort"
	"strings"

	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

const (
	// ClassLabel is the node label that holds a machine's GPU class.
	ClassLabel = "node-restriction.kubernetes.io/scav-gpu-class"

	// ReclaimedCondition is the pod condition set when a lender takes its
	// machine back.
	ReclaimedCondition = "scav.dev/Reclaimed"

	gpu = corev1.ResourceName("nvidia.com/gpu")
)

// Options are what a Job needs from the user.
type Options struct {
	// Name is the Job's name. When empty the name is generated from
	// GenerateName.
	Name string
	// GenerateName is the prefix of a generated name, used when Name is empty.
	GenerateName string
	Team         string
	Image        string
	// Class pins the Job to a GPU class when not empty.
	Class   string
	Command []string
	Env     map[string]string
	CPU     resource.Quantity
	Memory  resource.Quantity
	Storage resource.Quantity
	UID     int64
	Backoff int32
}

// Build returns the Job for o, in the namespace of its team.
func Build(o Options) *batchv1.Job {
	res := corev1.ResourceList{
		corev1.ResourceCPU:              o.CPU,
		corev1.ResourceMemory:           o.Memory,
		corev1.ResourceEphemeralStorage: o.Storage,
		gpu:                             resource.MustParse("1"),
	}
	keys := make([]string, 0, len(o.Env))
	for k := range o.Env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var env []corev1.EnvVar
	for _, k := range keys {
		env = append(env, corev1.EnvVar{Name: k, Value: o.Env[k]})
	}

	var selector map[string]string
	if o.Class != "" {
		selector = map[string]string{ClassLabel: o.Class}
	}
	grace := int64(30)
	no := false
	yes := true
	uid := o.UID
	backoff := o.Backoff

	return &batchv1.Job{
		TypeMeta: metav1.TypeMeta{APIVersion: "batch/v1", Kind: "Job"},
		ObjectMeta: metav1.ObjectMeta{
			Name:         o.Name,
			GenerateName: genName(o),
			Namespace:    o.Team,
		},
		Spec: batchv1.JobSpec{
			BackoffLimit: &backoff,
			PodFailurePolicy: &batchv1.PodFailurePolicy{Rules: []batchv1.PodFailurePolicyRule{{
				Action: batchv1.PodFailurePolicyActionIgnore,
				OnPodConditions: []batchv1.PodFailurePolicyOnPodConditionsPattern{{
					Type:   corev1.PodConditionType(ReclaimedCondition),
					Status: corev1.ConditionTrue,
				}},
			}}},
			Template: corev1.PodTemplateSpec{Spec: corev1.PodSpec{
				RestartPolicy:                 corev1.RestartPolicyNever,
				TerminationGracePeriodSeconds: &grace,
				NodeSelector:                  selector,
				SecurityContext: &corev1.PodSecurityContext{
					RunAsNonRoot:   &yes,
					RunAsUser:      &uid,
					SeccompProfile: &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault},
				},
				Containers: []corev1.Container{{
					Name:      "job",
					Image:     o.Image,
					Command:   o.Command,
					Env:       env,
					Resources: corev1.ResourceRequirements{Requests: res.DeepCopy(), Limits: res},
					SecurityContext: &corev1.SecurityContext{
						AllowPrivilegeEscalation: &no,
						Capabilities:             &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}},
					},
				}},
			}},
		},
	}
}

func genName(o Options) string {
	if o.Name != "" {
		return ""
	}
	if o.GenerateName != "" {
		return o.GenerateName
	}
	return BaseName(o.Image) + "-"
}

// BaseName is a DNS label made from the last path element of an image
// reference, without its tag or digest.
func BaseName(image string) string {
	s := image
	if i := strings.IndexByte(s, '@'); i >= 0 {
		s = s[:i]
	}
	if i := strings.LastIndexByte(s, '/'); i >= 0 {
		s = s[i+1:]
	}
	if i := strings.IndexByte(s, ':'); i >= 0 {
		s = s[:i]
	}
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
		default:
			b.WriteByte('-')
		}
	}
	out := strings.Trim(b.String(), "-")
	if len(out) > 40 {
		out = strings.Trim(out[:40], "-")
	}
	if out == "" {
		return "job"
	}
	return out
}
