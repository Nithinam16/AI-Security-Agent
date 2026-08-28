import subprocess
import sys
import time

def run_script(script_path, description):
    print(f"\n{'='*80}")
    print(f"🚀 RUNNING: {description} ({script_path})")
    print(f"{'='*80}")

    start_time = time.time()

    # Run the script using the current Python executable
    process = subprocess.Popen(
        [sys.executable, script_path],
        stdout=sys.stdout,
        stderr=sys.stderr
    )

    process.communicate()

    elapsed = time.time() - start_time

    if process.returncode != 0:
        print(f"\n❌ ERROR: {script_path} failed with exit code {process.returncode}")
        sys.exit(process.returncode)

    print(f"\n✅ SUCCESS: {script_path} completed in {elapsed:.1f} seconds.\n")

if __name__ == "__main__":
    import os
    os.environ["MLFLOW_ALLOW_FILE_STORE"] = "true"
    print("Starting Full AI-IDS Pipeline Execution...\n")

    pipeline_steps = [
        ("src/generate_eda_notebook.py", "Phase 1: EDA Notebook Generation"),
        ("src/preprocess_nsl_kdd.py",    "Phase 2: Data Preprocessing & Balancing"),
        ("src/train.py",                 "Phase 3: Model Training (RF & XGBoost)"),
        ("src/eval_report.py",           "Phase 4: Evaluation, ONNX Export & Reporting")
    ]

    total_start = time.time()

    for script, desc in pipeline_steps:
        run_script(script, desc)

    total_elapsed = time.time() - total_start
    print(f"{'='*80}")
    print(f"🎉 FULL PIPELINE COMPLETED SUCCESSFULLY in {total_elapsed:.1f} seconds!")
    print(f"{'='*80}")
