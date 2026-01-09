
import sys
import threading
import time
import signal
import logging

import argparse
from pathlib import Path

# Ensure the current directory is in sys.path
sys.path.append(str(Path(__file__).parent))

from app.core.capture import WinDivertCapture, MockWinDivertCapture
from app.core.rules import RuleEngine
from app.core.nat import NATEngine
from app.core.connection import ConnectionTable
from app.core.pipeline import PipelineProcessor
from app.dpi.engine import get_engine as get_dpi_engine

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s [%(levelname)s] %(name)s: %(message)s',
    datefmt='%Y-%m-%d %H:%M:%S'
)
logger = logging.getLogger('NGFW')

# Set application signatures path for DPI engine
import os
os.environ["APP_SIGNATURES_FILE"] = "config/app_signatures.json"

# API Server removed

def main():
    parser = argparse.ArgumentParser(description="NGFW (Core + DPI)")
    parser.add_argument('--filter', default='ip', help='WinDivert filter expression')
    parser.add_argument('--test', action='store_true', help='Run in test mode (Mock Capture)')
    parser.add_argument('--ignore-loopback', action='store_true', help='Suppress local loopback traffic logs')
    args = parser.parse_args()

    logger.info("Initializing NGFW...")

    # 1. Initialize Core Components
    conn_table = ConnectionTable(max_connections=1000000)
    conn_table.start_cleanup_thread()
    
    from app.core.rules import DefaultRules
    rule_engine = RuleEngine()
    # Load rules from config file using RuleParser
    try:
        from app.core.rules import RuleParser
        import json
        config_path = Path("config/firewall_rules.json")
        if config_path.exists():
            parser = RuleParser()
            parsed_rules = parser.parse_file(str(config_path))
            for rule in parsed_rules:
                rule_engine.add_rule(rule)
            
            if parser.errors:
                for err in parser.errors:
                    logger.error(f"Rule Config Error: {err}")
            
            logger.info(f"Loaded {len(parsed_rules)} rules from {config_path}")
        else:
            logger.warning(f"Config file {config_path} not found, using defaults")
            # Fallback to defaults
            from app.core.rules import DefaultRules
            rule_engine.add_rule(DefaultRules.allow_established())
            rule_engine.add_rule(DefaultRules.allow_loopback())
            rule_engine.add_rule(DefaultRules.drop_invalid())
            rule_engine.add_rule(DefaultRules.allow_icmp())
            rule_engine.add_rule(DefaultRules.allow_dns())
            rule_engine.add_rule(DefaultRules.default_drop())
    except Exception as e:
        logger.error(f"Failed to load rules: {e}")
        # Emergency defaults
        from app.core.rules import DefaultRules
        rule_engine.add_rule(DefaultRules.allow_established())
        rule_engine.add_rule(DefaultRules.default_drop())
    
    # 2. Initialize DPI Engine
    logger.info("Initializing DPI Engine...")
    dpi_engine = get_dpi_engine()
    try:
        dpi_engine.initialize()
    except Exception as e:
        logger.error(f"Failed to initialize DPI engine: {e}")
    
    # 3. Initialize Pipeline
    pipeline = PipelineProcessor(
        connection_table=conn_table,
        rule_engine=rule_engine,
        enable_dpi=True,
        ignore_loopback=args.ignore_loopback
    )

    # 5. Start Packet Capture
    CaptureBackend = MockWinDivertCapture if args.test else WinDivertCapture
    capture = CaptureBackend(filter_expr=args.filter)
    
    if not args.test and not capture.is_available():
        logger.critical("WinDivert not available. Please install it or run with --test.")
        return 1

    logger.info(f"Starting Capture ({'MOCK' if args.test else 'Live'})... Filter: {args.filter}")
    
    # Helper to print stats
    def log_stats(header="Final Statistics"):
        # Capture Stats
        cap_stats = capture.stats.to_dict()
        # Pipeline Stats
        pipe_stats = pipeline.get_stats()
        
        # Calculate derived stats
        l3_dropped = pipe_stats['l3_dropped']
        l3_allowed = pipe_stats['l3_allowed']  # Input to DPI
        dpi_dropped = pipe_stats['dpi_dropped']
        final_allowed = pipe_stats.get('final_allowed', 0)
        
        # Format output
        logger.info(
            f"\n=======================================================\n"
            f"               {header}                \n"
            f"=======================================================\n"
            f"PACKET CAPTURE:\n"
            f"  Total Captured:      {cap_stats['packets_captured']}\n"
            f"  Data Volume:         {cap_stats['bytes_captured']} bytes\n"
            f"  Capture Rate:        {cap_stats['packets_per_second']} pps\n"
            f"  Capture Errors:      {cap_stats['errors']}\n\n"
            f"PHASE 1: Core Processing (L3/L4 Rules)\n"
            f"  [BLOCK] L3 Dropped:  {l3_dropped}\n"
            f"  [PASS]  L3 Allowed:  {l3_allowed}  ->  (Sent to Phase 2)\n\n"
            f"PHASE 2: Deep Packet Inspection (L7)\n"
            f"  [BLOCK] DPI Dropped: {dpi_dropped}\n"
            f"  [PASS]  DPI Allowed: {final_allowed}\n\n"
            f"VERDICT SUMMARY:\n"
            f"  Total Blocked:       {l3_dropped + dpi_dropped}\n"
            f"  Total Allowed:       {final_allowed}\n"
            f"======================================================="
        )

    # Signal variables
    running = True

    # No continuous stats loop as requested by user
    # Stats will be printed only on exit.

    # Signal handling
    def signal_handler(sig, frame):
        nonlocal running
        logger.info("Stopping firewall...")
        running = False
        capture.stop()
        conn_table.stop_cleanup_thread()
        # signal handler interrupts the main thread? 
        # On Windows, pydivert recv might not yield to python signal handler immediately 
        # unless we are careful. But handle.close() in stop() should force it.
        # We DO NOT sys.exit() here to allow finally block to run.

    signal.signal(signal.SIGINT, signal_handler)
    signal.signal(signal.SIGTERM, signal_handler)

    try:
        # Start capture loop (blocking)
        logger.info(f"Starting Capture ({'MOCK' if args.test else 'Live'})... Filter: {args.filter}")
        capture.start(callback=pipeline.process_packet, blocking=True)
    except KeyboardInterrupt:
        pass # Handle manual interrupt if signal handler didn't catch it logic
    except Exception as e:
        logger.error(f"Capture loop error: {e}")
    finally:
        log_stats("Final Statistics")
        logger.info("Firewall stopped.")
        # Ensure hard exit if threads linger
        import os
        os._exit(0)

if __name__ == "__main__":
    main()
