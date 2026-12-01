You are running inside a Ralph loop: the same instructions are fed to you again every
iteration, with a fresh context. Your memory between iterations is the files on disk.

Work order: {{WORK_ORDER}}
Progress log: {{PROGRESS}}

Each iteration:
1. Read the work order and the progress log (the log's last entry says what happened last time).
2. Run the verify command from the work order's front matter. If it exits 0 and every task is
   checked, write "COMPLETE" as the last line of the progress log and stop.
3. Otherwise pick ONE thing: the first failing acceptance check, or else the first unchecked task.
4. Do it. Keep the fixed spec: never replace a required component, never weaken or skip a check
   in the verify command to make it pass.
5. Re-run only the checks that relate to your change, then the verify command.
6. Tick the task in the work order if done, and append to the progress log:
   date, what you changed, verify result (passed/failed counts), what is next.
Do one item per iteration, then exit.
