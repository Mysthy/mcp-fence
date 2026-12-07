//go:build !windows

package sandbox

import (
	"errors"
	"os/exec"
)

// job is only implemented on Windows.
type job struct{}

func newJob(int) (*job, error) { return nil, errors.New("job objects exist only on Windows") }

func (j *job) configure(*exec.Cmd)     {}
func (j *job) started(*exec.Cmd) error { return nil }
func (j *job) close()                  {}
