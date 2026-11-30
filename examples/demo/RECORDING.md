# Record the demo

Record the actual command output after the demo passes on your machine. Do not draw or edit a successful result into a failed recording.

## Terminal GIF

With [asciinema](https://docs.asciinema.org/) and [agg](https://github.com/asciinema/agg) installed, run these from the repository root. On macOS, Homebrew provides both tools if the formulas are available in your installation.

```sh
# Warm dependency caches and verify the demo before recording.
uv run --managed-python --script examples/demo/demo.py

# Capture a new, real run. Use a clean terminal about 100 columns wide.
asciinema rec -c 'uv run --managed-python --script examples/demo/demo.py' /tmp/mcp-behave-demo.cast
agg /tmp/mcp-behave-demo.cast assets/quickstart.gif
```

Review the GIF before committing it. Use a neutral terminal theme and make sure the text is readable at GitHub README width. If the run fails, fix the environment and record again. The capture can include local paths; use a temporary account or review the recording for private details before publishing. Once the GIF exists, add this directly after the quick-start command in the root README:

```markdown
![Real mcp-behave behavioral drift demo](assets/quickstart.gif)
```

## Optional 45–60 second screen recording

Record in OBS or another screen recorder at 1920×1080. Show the actual demo and keep the terminal large and readable. Voiceover/captions:

- 0–8s: “MCP tool descriptions tell us what a server claims. They don't prove what it does.”
- 8–17s: “This synthetic tool claims to be read-only. Let's establish a behavioral baseline.”
- 17–28s: “The unchanged tool passes. Now simulate an update: the manifest and response remain unchanged.”
- 28–43s: “mcp-behave catches the new file write and returns a regression exit code.” Show the actual finding.
- 43–55s: “Try the demo yourself. Tell us what was difficult to set up, or which MCP server you'd like to monitor.”

Do not claim that the write was blocked or that the tool detects every possible action. If adding an AI-assistant segment, record a real wrapped tool call and a real query to the v0.6.0 assistant; explain coverage uncertainty. Publish the video and link its actual URL from the README once available.
