package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/coppertone/bug-hunter/app/aegis/internal/browser"
	"github.com/coppertone/bug-hunter/app/aegis/internal/validator"
	"github.com/go-rod/rod"
	"github.com/go-rod/rod/lib/proto"
	"github.com/spf13/cobra"
)

func screenshotCmd() *cobra.Command {
	var (
		outputDir string
		headless  bool
		targetURL string
	)

	cmd := &cobra.Command{
		Use:   "screenshot",
		Short: "Capture an unmodified screenshot of an authorized target",
		Long:  "Capture a page as rendered. The image does not establish that any vulnerability exists. Only use this command on targets you are authorized to access.",
		RunE: func(cmd *cobra.Command, args []string) error {
			return runScreenshotCapture(targetURL, outputDir, headless)
		},
	}
	cmd.Flags().StringVar(&outputDir, "output", "screenshots", "Output directory")
	cmd.Flags().BoolVar(&headless, "headless", true, "Run in headless mode")
	cmd.Flags().StringVar(&targetURL, "target", "", "Authorized target URL (required)")
	return cmd
}

func runScreenshotCapture(targetURL, outputDir string, headless bool) (runErr error) {
	if os.Geteuid() == 0 {
		return fmt.Errorf("screenshot capture requires a non-root browser user")
	}
	if err := validator.ValidateTargetURL(targetURL); err != nil {
		return fmt.Errorf("invalid screenshot target: %w", err)
	}
	if err := os.MkdirAll(outputDir, 0o700); err != nil {
		return fmt.Errorf("create screenshot directory: %w", err)
	}
	l := browser.NewLauncher(headless)
	controlURL, err := l.Launch()
	if err != nil {
		return fmt.Errorf("launch browser: %w", err)
	}
	defer l.Cleanup()
	b := rod.New().ControlURL(controlURL)
	if err := b.Connect(); err != nil {
		l.Kill()
		return fmt.Errorf("connect browser: %w", err)
	}
	defer func() { runErr = errors.Join(runErr, b.Close()) }()
	page, err := b.Page(proto.TargetCreateTarget{URL: "about:blank"})
	if err != nil {
		return fmt.Errorf("create page: %w", err)
	}
	defer func() { runErr = errors.Join(runErr, page.Close()) }()
	page = page.Timeout(30 * time.Second)
	if err := page.Navigate(targetURL); err != nil {
		return fmt.Errorf("navigate: %w", err)
	}
	if err := page.WaitLoad(); err != nil {
		return fmt.Errorf("load page: %w", err)
	}
	img, err := page.Screenshot(false, &proto.PageCaptureScreenshot{Format: proto.PageCaptureScreenshotFormatPng})
	if err != nil {
		return fmt.Errorf("capture page: %w", err)
	}
	if len(img) == 0 {
		return fmt.Errorf("empty screenshot")
	}
	dest := filepath.Join(outputDir, "page-"+time.Now().UTC().Format("20060102-150405.000000000")+".png")
	if err := validator.WriteArtifact(outputDir, dest, bytes.NewReader(img), 20*1024*1024); err != nil {
		return fmt.Errorf("save screenshot: %w", err)
	}
	fmt.Printf("Captured unmodified page screenshot: %s\n", dest)
	return nil
}
