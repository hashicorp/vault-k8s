// Copyright IBM Corp. 2019, 2025
// SPDX-License-Identifier: MPL-2.0

package agent

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newTestAgent(t *testing.T, annotations map[string]string) *Agent {
	t.Helper()
	pod := testPod(annotations)
	agentConfig := AgentConfig{
		Image:              "foobar-image",
		Address:            "http://foobar:1234",
		AuthType:           DefaultVaultAuthType,
		AuthPath:           "test",
		Namespace:          "test",
		UserID:             "1000",
		GroupID:            "100",
		SameID:             DefaultAgentRunAsSameUser,
		SetSecurityContext: DefaultAgentSetSecurityContext,
		DefaultTemplate:    "map",
		ResourceRequestCPU: DefaultResourceRequestCPU,
		ResourceRequestMem: DefaultResourceRequestMem,
		ResourceLimitCPU:   DefaultResourceLimitCPU,
		ResourceLimitMem:   DefaultResourceLimitMem,
		ExitOnRetryFailure: DefaultTemplateConfigExitOnRetryFailure,
	}
	require.NoError(t, Init(pod, agentConfig))
	agent, err := New(pod)
	require.NoError(t, err)
	require.NoError(t, agent.Validate())
	return agent
}

func TestContainerInitSidecarArgs(t *testing.T) {
	tests := map[string]struct {
		annotations map[string]string
		expectedArg string
	}{
		"default": {
			annotations: map[string]string{AnnotationVaultRole: "foobar"},
			expectedArg: "[ -f /home/vault/.vault-agent-init-done ] && exit 0; " +
				"echo ${VAULT_CONFIG?} | base64 -d > /home/vault/config.json && " +
				"vault agent -config=/home/vault/config.json && " +
				"touch /home/vault/.vault-agent-init-done",
		},
		"configmap": {
			annotations: map[string]string{
				AnnotationVaultRole:      "foobar",
				AnnotationAgentConfigMap: "foobarConfigMap",
			},
			expectedArg: "[ -f /home/vault/.vault-agent-init-done ] && exit 0; " +
				"touch /home/vault/.vault-token && " +
				"vault agent -config=/vault/configs/config-init.hcl && " +
				"touch /home/vault/.vault-agent-init-done",
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			agent := newTestAgent(t, tt.annotations)

			init, err := agent.ContainerInitSidecar()
			require.NoError(t, err)
			require.Len(t, init.Args, 1)
			assert.Equal(t, tt.expectedArg, init.Args[0])

			// The long-running sidecar must not be guarded.
			sidecar, err := agent.ContainerSidecar()
			require.NoError(t, err)
			require.Len(t, sidecar.Args, 1)
			assert.NotContains(t, sidecar.Args[0], InitCompleteFile)
		})
	}
}

// TestInitContainerArgShell executes the generated init command with a real
// shell to verify it only skips after a prior successful run.
func TestInitContainerArgShell(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("sh not available")
	}

	dir := t.TempDir()
	marker := filepath.Join(dir, "done")
	counter := filepath.Join(dir, "runs")
	failFlag := filepath.Join(dir, "fail")

	// Stand-in for `vault agent`: records each invocation and fails while failFlag exists.
	fakeAgent := fmt.Sprintf("echo run >> %s && [ ! -f %s ]", counter, failFlag)
	arg := strings.ReplaceAll(initContainerArg(fakeAgent), InitCompleteFile, marker)

	run := func() error {
		return exec.Command(sh, "-ec", arg).Run()
	}
	runs := func() int {
		b, err := os.ReadFile(counter)
		if os.IsNotExist(err) {
			return 0
		}
		require.NoError(t, err)
		return strings.Count(string(b), "run")
	}

	// A failed attempt must exit non-zero and must not write the marker,
	// so the kubelet's retry actually re-runs the agent.
	require.NoError(t, os.WriteFile(failFlag, nil, 0o600))
	assert.Error(t, run())
	assert.NoFileExists(t, marker)
	assert.Error(t, run())
	assert.Equal(t, 2, runs())

	// A successful attempt writes the marker.
	require.NoError(t, os.Remove(failFlag))
	assert.NoError(t, run())
	assert.FileExists(t, marker)
	assert.Equal(t, 3, runs())

	// Subsequent restarts are a no-op that exits 0 without running the agent.
	assert.NoError(t, run())
	assert.NoError(t, run())
	assert.Equal(t, 3, runs())
}
