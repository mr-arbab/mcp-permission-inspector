# Distribution Checklist

Public URLs are intentionally not filled in. Record each real URL here only after it exists.

## GitHub
- [ ] Create the repository (name and owner decided at release time)
- [ ] Push `main`; confirm `.gitignore` excludes `HANDOFF.md`
- [ ] Set description: "Know what your AI agent can access." and topics: mcp, security, ai-agents, claude, codex
- [ ] Confirm MIT license detected; tag `v0.1.0` and create a release

## GitHub Pages
- [ ] Settings → Pages → deploy from branch `main`, folder `/docs`
- [ ] Open the published page; run the synthetic demo, inspect, compare, copy, export
- [ ] Confirm no console errors or blocked-by-CSP requests (browser verification still pending)

## skills.sh
- [ ] Confirm submission requirements at release time (not assumed here)
- [ ] Submit `skills/mcp-permission-inspector/SKILL.md`; verify frontmatter and word count (≤350)

## PhynixClub Explore
- [ ] Publish `publication.md` as an Explore article
- [ ] Link the live tool and repository once they exist

## Sitemap and RSS
- [ ] Add the Explore article URL to the PhynixClub sitemap
- [ ] Add the article to the RSS feed
- [ ] Validate both after deploy
