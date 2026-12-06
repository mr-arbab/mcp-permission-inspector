# PhynixClub release workflow

Use this checklist for SOURCE 009–020. Record each result once and carry forward existing test evidence for the commit being released.

1. Verify the commit and working tree with `git rev-parse --short HEAD` and `git status --short --branch`. Check `gh auth status` for the expected GitHub account. Confirm that the registered phynix-browser connection can reach the authorized PhynixClub tab and the local viewer.
2. Use synthetic fixtures in the browser to check rendering, supported input formats, findings, comparison, sanitized export, credential redaction and invalid inputs. Check console and network activity. Rerun relevant tests after a release-blocking fix. Static findings describe configuration indicators. Runtime permissions remain unknown.
3. Before pushing, review the history to be published for private handoffs, sensitive files and local configurations. Create or reuse the public repository with `gh`. Push the release branch, enable GitHub Pages from the static site directory and verify the deployed viewer. Verify the public skill file and check skills.sh discovery once without installing the skill.
4. Search PhynixClub for duplicates. Publish one public Explore Resource using `publication.md` and verified product links. Open its permalink without authentication and check Sitemap and RSS inclusion. Record verified publication links in the README, distribution checklist and skill, then commit and push the release documentation.
5. If a check fails, make one focused recovery attempt and record the exact blocker. Request manual sign-in when authentication is required. Mark the source LIVE after public verification and publication succeed.

For the SOURCE 008 workflow, `gh api user --jq .login` confirmed the account. Attach phynix-browser to the existing Chrome session. In PhynixClub Create, select **Resource**, **Explore (everyone)** and **Anyone can read this**, then publish once. Verify the permalink and feed entries with public requests. From the existing Chrome tab, same-origin requests with `credentials: 'omit'` can verify public access without using the signed-in session.
