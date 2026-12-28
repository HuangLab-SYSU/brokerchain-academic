package seniorsync

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"blockEmulator/global"
	"blockEmulator/utils"

	"github.com/google/uuid"
)

type SyncStatus struct {
	Active     bool   `json:"active"`
	Completed  bool   `json:"completed"`
	EtaSeconds int64  `json:"eta_seconds"`
	Message    string `json:"message"`
}

var (
	statusMu      sync.RWMutex
	currentStatus = SyncStatus{Message: ""}
)

func GetStatus() SyncStatus {
	statusMu.RLock()
	defer statusMu.RUnlock()
	return currentStatus
}

func setStatus(s SyncStatus) {
	statusMu.Lock()
	currentStatus = s
	statusMu.Unlock()
}

type startRequest struct {
	PublicKey string `json:"PublicKey"`
	RandomStr string `json:"RandomStr"`
	Sign1     string `json:"Sign1"`
	Sign2     string `json:"Sign2"`
}

type chunkRequest struct {
	PublicKey string `json:"PublicKey"`
	RandomStr string `json:"RandomStr"`
	Sign1     string `json:"Sign1"`
	Sign2     string `json:"Sign2"`
	SessionID string `json:"SessionID"`
}

type syncResponse struct {
	SessionID           string `json:"session_id"`
	StartedAt           int64  `json:"started_at"`
	DurationSeconds     int    `json:"duration_seconds"`
	TotalBytes          int64  `json:"total_bytes"`
	SentBytes           int64  `json:"sent_bytes"`
	PollIntervalSeconds int    `json:"poll_interval_seconds"`
	CheckpointHeight    int64  `json:"checkpoint_height"`
	CheckpointHash      string `json:"checkpoint_hash"`
	Completed           bool   `json:"completed"`
	EtaSeconds          int64  `json:"eta_seconds"`
	ElapsedSeconds      int64  `json:"elapsed_seconds"`
	Data                []byte `json:"data"`
	Error               string `json:"error"`
}

var httpClient = &http.Client{Timeout: 20 * time.Second}

func postJSON(path string, payload interface{}, out interface{}) error {
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	url := "http://" + global.ServerHost + ":" + global.ServerPort + "/" + path
	resp, err := httpClient.Post(url, "application/json", bytes.NewReader(body))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("sync http status %s", resp.Status)
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("decode sync response: %w", err)
	}
	return nil
}

func formatETA(sec int64) string {
	if sec < 0 {
		sec = 0
	}
	return fmt.Sprintf("%02d:%02d", sec/60, sec%60)
}

func printProgress(eta int64) {
	fmt.Printf("\r正在同步数据... 预计剩余时间: %s   ", formatETA(eta))
}

func requestStart() (syncResponse, error) {
	var out syncResponse
	randStr := uuid.New().String()
	sign1, sign2, err := utils.SignECDSA(global.PrivateKeyBigInt, randStr)
	if err != nil {
		return out, err
	}
	req := startRequest{
		PublicKey: global.PublicKey,
		RandomStr: randStr,
		Sign1:     sign1,
		Sign2:     sign2,
	}
	if err := postJSON("senior/sync/start", req, &out); err != nil {
		return out, err
	}
	if out.Error != "" {
		return out, fmt.Errorf("%s", out.Error)
	}
	if out.SessionID == "" {
		return out, fmt.Errorf("empty sync session")
	}
	return out, nil
}

func requestChunk(sessionID string) (syncResponse, error) {
	var out syncResponse
	randStr := uuid.New().String()
	sign1, sign2, err := utils.SignECDSA(global.PrivateKeyBigInt, randStr+sessionID)
	if err != nil {
		return out, err
	}
	req := chunkRequest{
		PublicKey: global.PublicKey,
		RandomStr: randStr,
		Sign1:     sign1,
		Sign2:     sign2,
		SessionID: sessionID,
	}
	if err := postJSON("senior/sync/chunk", req, &out); err != nil {
		return out, err
	}
	if out.Error != "" {
		return out, fmt.Errorf("%s", out.Error)
	}
	return out, nil
}

// StartAndSync simulates downloading a small amount of sync data from the
// supervisor before a senior node is allowed to join. It is only called for
// senior nodes; junior nodes never enter this path.
func StartAndSync() error {
	setStatus(SyncStatus{Active: true, Completed: false, EtaSeconds: 0, Message: "syncing"})
	resp, err := requestStart()
	if err != nil {
		setStatus(SyncStatus{Active: false, Completed: false, Message: err.Error()})
		return err
	}
	sessionID := resp.SessionID
	interval := resp.PollIntervalSeconds
	if interval < 1 {
		interval = 1
	}
	if interval > 10 {
		interval = 10
	}

	if resp.Completed {
		fmt.Println("数据同步已完成")
		setStatus(SyncStatus{Active: false, Completed: true, EtaSeconds: 0, Message: "completed"})
		return nil
	}

	eta := resp.EtaSeconds
	if eta <= 0 {
		eta = int64(resp.DurationSeconds)
	}
	printProgress(eta)

	for {
		time.Sleep(time.Duration(interval) * time.Second)
		chunk, err := requestChunk(sessionID)
		if err != nil {
			// If the session was lost or the supervisor restarted, start again
			// can resume the same persisted session by address.
			if strings.Contains(err.Error(), "session") {
				resp, serr := requestStart()
				if serr == nil {
					sessionID = resp.SessionID
					if resp.PollIntervalSeconds >= 1 && resp.PollIntervalSeconds <= 10 {
						interval = resp.PollIntervalSeconds
					}
					if resp.Completed {
						fmt.Println()
						fmt.Println("数据同步已完成")
						setStatus(SyncStatus{Active: false, Completed: true, EtaSeconds: 0, Message: "completed"})
						return nil
					}
					eta = resp.EtaSeconds
					printProgress(eta)
					continue
				}
			}
			setStatus(SyncStatus{Active: true, Completed: false, EtaSeconds: eta, Message: "retrying"})
			fmt.Printf("\r正在同步数据... 正在重试连接   ")
			continue
		}

		// The returned data is intentionally unused; receiving it exercises the
		// actual transfer path without rebuilding state or executing anything.
		_ = chunk.Data
		eta = chunk.EtaSeconds
		if !chunk.Completed {
			printProgress(eta)
			setStatus(SyncStatus{Active: true, Completed: false, EtaSeconds: eta, Message: "syncing"})
			continue
		}
		fmt.Println()
		fmt.Println("数据同步已完成")
		setStatus(SyncStatus{Active: false, Completed: true, EtaSeconds: 0, Message: "completed"})
		return nil
	}
}
