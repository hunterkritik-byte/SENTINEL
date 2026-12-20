package main

import (
	"context"
	"errors"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/hunterkritik-byte/SENTINEL/internal/worker"
)

func main() {
	url:=os.Getenv("DATABASE_URL");if url==""{log.Fatal("DATABASE_URL is required")}
	ctx,stop:=signal.NotifyContext(context.Background(),os.Interrupt,syscall.SIGTERM);defer stop()
	cfg,err:=pgxpool.ParseConfig(url);if err!=nil{log.Fatal(err)}
	cfg.MaxConns=3
	db,err:=pgxpool.NewWithConfig(ctx,cfg);if err!=nil{log.Fatal(err)};defer db.Close()
	if err=db.Ping(ctx);err!=nil{log.Fatal(err)}
	root:=os.Getenv("SENTINEL_EVIDENCE_DIR");if root==""{root="./data/evidence"}
	r:=worker.Runner{DB:db,EvidenceRoot:root}
	log.Print("SENTINEL worker started; metadata-only mode")
	ticker:=time.NewTicker(r.PollInterval);defer ticker.Stop()
	for {
		select {
		case <-ctx.Done(): log.Print("worker stopped");return
		case <-ticker.C:
			jobCtx,cancel:=context.WithTimeout(ctx,10*time.Second)
			err:=r.ProcessOne(jobCtx);cancel()
			if err!=nil && !errors.Is(err,worker.ErrNoJob){log.Printf("worker error: %v",err)}
		}
	}
}
