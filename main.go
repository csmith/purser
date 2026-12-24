package main

import (
	"context"
	"flag"
	"log/slog"
	"maps"
	"os"
	"os/signal"
	"slices"
	"syscall"
	"time"

	"github.com/csmith/envflag/v2"
	"github.com/csmith/slogflags"
	"github.com/moby/moby/client"
)

var (
	cacheDir   = flag.String("cache-dir", ".data/cache", "Directory to store cached vulnerability information")
	outputDir  = flag.String("output-dir", ".data/output", "Directory to write reports to")
	scanPeriod = flag.Duration("scan-period", time.Hour*12, "How often to scan for vulnerabilities")
	swarm      = flag.Bool("swarm", false, "Whether or not to include images from all tasks running in Docker Swarm")
)

func main() {
	envflag.Parse()
	_ = slogflags.Logger(slogflags.WithSetDefault(true))

	ctx, cancel := context.WithCancel(context.Background())
	scanner := NewScanner(context.Background(), *cacheDir)
	ticker := time.NewTicker(*scanPeriod)

	slog.Info("Purser is running", "scan-period", *scanPeriod, "cache-dir", *cacheDir)

	c := make(chan os.Signal, 1)
	signal.Notify(c, syscall.SIGINT, syscall.SIGTERM)

	slog.Info("Performing initial scan")
	performScan(ctx, scanner)

	for {
		select {
		case <-ticker.C:
			slog.Info("Starting scan")
			performScan(ctx, scanner)
		case <-c:
			slog.Info("Signal received, shutting down")
			cancel()
			return
		}
	}
}

func performScan(ctx context.Context, scanner *Scanner) {
	res, err := scanContainers(ctx, scanner)
	if err != nil {
		slog.Error("Failed to scan containers", "error", err)
		os.Exit(1)
	}

	slog.Info("Scan complete", "vulnerabilities", len(res.Vulnerabilities), "errors", len(res.ScanErrors))

	err = renderTemplates(*outputDir, res)
	if err != nil {
		slog.Error("Failed to render templates", "error", err)
		os.Exit(1)
	}
}

func scanContainers(ctx context.Context, scanner *Scanner) (*ScanResult, error) {
	containers, err := listContainers(ctx)
	if err != nil {
		return nil, err
	}

	vulns := make(map[string]SourcedVulnerability)
	var images []ScannedImage
	var scanErrors []ScanError
	done := 0

	for image := range containers {
		slog.Info("Scanning image", "image", image, "remaining", len(containers)-done)
		res, imageOS, err := scanner.Scan(ctx, image)
		if err != nil {
			slog.Error("Failed to scan image", "image", image, "error", err)
			scanErrors = append(scanErrors, ScanError{
				Image:      image,
				Error:      err.Error(),
				Containers: containers[image],
			})
			continue
		}

		images = append(images, ScannedImage{
			Image:      image,
			OS:         imageOS,
			Containers: containers[image],
		})

		for j := range res {
			key := res[j].Fingerprint
			if res[j].ID != "" {
				key = res[j].ID
			}

			if s, ok := vulns[key]; ok {
				s.Images = append(s.Images, image)
				s.Containers = append(s.Containers, containers[image]...)
				s.Packages = append(s.Packages, res[j].Packages...)
				vulns[key] = s
			} else {
				vulns[key] = SourcedVulnerability{
					Vulnerability: res[j],
					Images:        []string{image},
					Containers:    containers[image],
				}
			}
		}

		done++
	}

	return &ScanResult{
		Time:            time.Now(),
		Images:          images,
		Vulnerabilities: slices.Collect(maps.Values(vulns)),
		ScanErrors:      scanErrors,
	}, nil
}

func listContainers(ctx context.Context) (map[string][]Container, error) {
	c, err := client.New(client.FromEnv)
	if err != nil {
		return nil, err
	}
	defer func() { _ = c.Close() }()

	if *swarm {
		return listSwarmContainers(ctx, c)
	}

	return listNormalContainers(ctx, c)
}

func listSwarmContainers(ctx context.Context, c *client.Client) (map[string][]Container, error) {
	tasks, err := c.TaskList(ctx,
		client.TaskListOptions{
			Filters: client.Filters{
				"desired-state": {"running": true},
			},
		},
	)
	if err != nil {
		return nil, err
	}

	images := make(map[string][]Container)
	for i := range tasks.Items {
		task := tasks.Items[i]
		slog.Debug(
			"Found swarm task",
			"id", task.ID,
			"name", task.Name,
			"status", task.Status,
			"runtime", task.Spec.Runtime,
		)
		if task.Spec.ContainerSpec != nil {
			image := task.Spec.ContainerSpec.Image
			images[image] = append(
				images[image],
				Container{
					ID:   task.ID,
					Name: task.Name,
				},
			)
		}
	}

	return images, nil
}

func listNormalContainers(ctx context.Context, c *client.Client) (map[string][]Container, error) {
	containers, err := c.ContainerList(ctx,
		client.ContainerListOptions{
			Filters: client.Filters{
				"status": {"running": true},
			},
		},
	)
	if err != nil {
		return nil, err
	}

	images := make(map[string][]Container)
	for i := range containers.Items {
		container := containers.Items[i]
		images[container.Image] = append(
			images[container.Image],
			Container{
				ID:   container.ID,
				Name: container.Names[0][1:],
			},
		)
	}

	return images, nil
}
