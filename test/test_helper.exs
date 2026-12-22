# DEFANG_MAX_RUNS raises the runs of the properties, which then need more time.
if System.get_env("DEFANG_MAX_RUNS"), do: ExUnit.start(timeout: :infinity), else: ExUnit.start()
