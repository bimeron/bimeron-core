package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"
)

// Start the rollback budget only when rollback begins; activation may exhaust
// the operation deadline. All rollback phases share this one bounded budget.
func updateRollbackContext(parent context.Context) (func() context.Context, func()) {
	var cleanup context.Context
	var cancel context.CancelFunc
	return func() context.Context {
			if cleanup == nil {
				cleanup, cancel = context.WithTimeout(context.WithoutCancel(parent), 30*time.Second)
			}
			return cleanup
		}, func() {
			if cancel != nil {
				cancel()
			}
		}
}

var errUpdateRolledBack = errors.New("previous executable restored")
var errManagedUpdateReconcile = errors.New("managed update outcome requires reconciliation")

func restorePreviousService(err error, wasRunning bool, restart func() error) error {
	if errors.Is(err, errUpdateRolledBack) && wasRunning {
		if restartErr := restart(); restartErr != nil {
			return errors.Join(err, restartErr)
		}
	}
	return err
}

// A stop can succeed in SCM/systemd even when its final observation fails.
// Establish restoration before stopping, while the original image is intact.
func runServiceUpdate(wasRunning bool, stop, replace, restart func() error) error {
	if err := stop(); err != nil {
		if wasRunning {
			return errors.Join(err, restart())
		}
		return err
	}
	return restorePreviousService(replace(), wasRunning, restart)
}

// All paths are checked by the Windows caller and remain in the protected install directory.
// Keep the backup if restoration fails; never silently delete the last working executable.
func replaceServiceExecutable(target, staged, backup string, activate, deactivate func() error) error {
	return replaceServiceExecutableWithReceipt(target, staged, backup, activate, deactivate, nil)
}

type managedServiceUpdateReceipt struct {
	// readyAndSeal verifies the running image and authenticated readiness and
	// durably publishes the receipt. On rollback it must first start SOURCE.
	readyAndSeal func(rolledBack bool) error
}

func replaceServiceExecutableWithReceipt(target, staged, backup string, activate, deactivate func() error, managed *managedServiceUpdateReceipt) error {
	if managed != nil && managed.readyAndSeal == nil {
		return errManagedUpdateReconcile
	}
	if _, err := os.Lstat(backup); !os.IsNotExist(err) {
		return failedServiceSwap(managed, fmt.Errorf("previous update backup exists or cannot be inspected"))
	}
	if err := os.Rename(target, backup); err != nil {
		return failedServiceSwap(managed, err)
	}
	if err := os.Rename(staged, target); err != nil {
		return restoreServiceBackup(target, backup, err, managed)
	}
	if err := activate(); err != nil {
		if stopErr := deactivate(); stopErr != nil {
			blocked := errors.Join(err, fmt.Errorf("rollback blocked; backup retained: %w", stopErr))
			if managed != nil {
				return errors.Join(blocked, errManagedUpdateReconcile)
			}
			return blocked
		}
		if managed != nil {
			if _, statErr := os.Lstat(staged); !os.IsNotExist(statErr) {
				return errors.Join(err, errManagedUpdateReconcile)
			}
			if moveErr := os.Rename(target, staged); moveErr != nil {
				return errors.Join(err, moveErr, errManagedUpdateReconcile)
			}
		} else if removeErr := os.Remove(target); removeErr != nil {
			return errors.Join(err, removeErr)
		}
		return restoreServiceBackup(target, backup, err, managed)
	}
	if managed != nil {
		if err := managed.readyAndSeal(false); err != nil {
			return errors.Join(err, errManagedUpdateReconcile)
		}
	}
	if err := os.Remove(backup); err != nil {
		return fmt.Errorf("updated successfully but backup cleanup failed: %w", err)
	}
	return nil
}

func failedServiceSwap(managed *managedServiceUpdateReceipt, err error) error {
	if managed != nil {
		return errors.Join(err, errManagedUpdateReconcile)
	}
	return errors.Join(err, errUpdateRolledBack)
}

func restoreServiceBackup(target, backup string, cause error, managed *managedServiceUpdateReceipt) error {
	if managed == nil {
		if err := os.Rename(backup, target); err != nil {
			return errors.Join(cause, err)
		}
		return errors.Join(cause, errUpdateRolledBack)
	}
	// Keep the preimage name and identity until SOURCE is ready and sealed.
	// Managed callers must establish same-volume hard-link support before effect.
	if err := os.Link(backup, target); err != nil {
		return errors.Join(cause, err, errManagedUpdateReconcile)
	}
	if err := managed.readyAndSeal(true); err != nil {
		return errors.Join(cause, err, errManagedUpdateReconcile)
	}
	if err := removeRolledBackServiceBackup(backup); err != nil {
		return errors.Join(cause, fmt.Errorf("restored successfully but backup cleanup failed: %w", err))
	}
	return cause
}

func activateServiceUpdate(ctx context.Context, wasRunning, force bool, start, ready func() error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !wasRunning && !force {
		return nil
	}
	if err := start(); err != nil {
		return err
	}
	return ready()
}
func finishRepairSidecar(result error, finalize func(bool) error, deactivate func() error) error {
	if result != nil {
		if err := deactivate(); err != nil {
			return errors.Join(result, err)
		}
	}
	return errors.Join(result, finalize(result == nil))
}
