package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/livepeer/control-center/runtime/transport"
)

const (
	upgradePlanAPI = "/apis/upgrade.cattle.io/v1/namespaces/system-upgrade/plans/"
	upgradeJobAPI  = "/apis/batch/v1/namespaces/system-upgrade/jobs"
	retryKey       = "livepeer.io/retry-upgrade-job"
)

var pinnedUpgradeImage = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9./:_-]*@sha256:[a-f0-9]{64}$`)

func retryUpgrades(ctx context.Context) error {
	kube, err := transport.InCluster()
	if err != nil {
		return err
	}
	reportsLoop(ctx, "upgrade retry", 30*time.Second, func(ctx context.Context) error {
		return errors.Join(retryUpgradePlan(ctx, kube, "livepeer-k3s"), retryUpgradePlan(ctx, kube, "livepeer-host-components"))
	})
	return nil
}

func retryUpgradePlan(ctx context.Context, kube *transport.Kube, name string) error {
	var plan struct {
		Metadata struct {
			ResourceVersion string `json:"resourceVersion"`
		} `json:"metadata"`
		Spec struct {
			Version string `json:"version"`
			Upgrade struct {
				Image string `json:"image"`
			} `json:"upgrade"`
		} `json:"spec"`
		Status struct {
			LatestHash    string                `json:"latestHash"`
			LatestVersion string                `json:"latestVersion"`
			Conditions    []transport.Condition `json:"conditions"`
		} `json:"status"`
	}
	path := upgradePlanAPI + name
	if err := kube.Request(ctx, http.MethodGet, path, nil, &plan); err != nil {
		if transport.IsStatus(err, http.StatusNotFound) {
			return nil
		}
		return err
	}
	hash := plan.Status.LatestHash
	if !pinnedUpgradeImage.MatchString(plan.Spec.Upgrade.Image) ||
		hash == "" || plan.Metadata.ResourceVersion == "" || plan.Status.LatestVersion != strings.ReplaceAll(plan.Spec.Version, "+", "-") {
		return nil
	}
	failed := false
	for _, c := range plan.Status.Conditions {
		if c.Type == "Complete" && c.Status == "False" && c.Reason == "JobFailed" {
			failed = true
			break
		}
	}
	if !failed {
		return nil
	}

	var jobs struct {
		Items []json.RawMessage `json:"items"`
	}
	selector := "upgrade.cattle.io/plan=" + name + ",plan.upgrade.cattle.io/" + name + "=" + hash
	if err := kube.Request(ctx, http.MethodGet, upgradeJobAPI+"?labelSelector="+url.QueryEscape(selector), nil, &jobs); err != nil {
		return err
	}
	if len(jobs.Items) != 0 {
		return nil
	}
	// SUC deduplicates reconciliation by resource version. Advance it only
	// while the failed Plan has no Job, leaving the release hash unchanged.
	return kube.Request(ctx, http.MethodPatch, path, map[string]any{"metadata": map[string]any{
		"resourceVersion": plan.Metadata.ResourceVersion,
		"annotations":     map[string]string{retryKey: plan.Metadata.ResourceVersion},
	}}, nil)
}
