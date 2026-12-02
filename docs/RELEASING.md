# Publishing RouteDoctor releases

The tag-triggered [release workflow](../.github/workflows/release.yml) builds
downloadable Windows and Linux executables. Build output stays out of the source
repository; executables are attached to the GitHub Release.

## First upload

1. Create a repository named `routedoctor` on GitHub. Choose Public for public
   downloads. Leave the initial README, gitignore and license options unchecked.
2. In the local project root, commit the current source and set the remote URL.

The repository is [`imammbgn/RouteDoctor`](https://github.com/imammbgn/RouteDoctor):

```sh
cd ~/tools/project/routedoctor
git add -A
git commit -m "Prepare RouteDoctor 0.3.1 and automated binary releases"
git remote add origin https://github.com/imammbgn/RouteDoctor.git
git push -u origin main
```

Authenticate with your configured GitHub SSH key or HTTPS credential manager.
The project does not need a personal access token stored in source or workflow
secrets: the release job uses the built-in `GITHUB_TOKEN`.

## Publish 0.3.1

After the source push succeeds:

```sh
git tag -a v0.3.1 -m "RouteDoctor 0.3.1"
git push origin v0.3.1
```

Open the repository's **Actions** tab and select **Release**. It:

1. Checks that `v0.3.1` matches the package version in `Cargo.toml`.
2. Builds on Linux and native Windows runners, using Rust 1.99.1 and `Cargo.lock`.
3. Runs format checks, unit tests, Clippy, and the local two-process tunnel test.
4. Collects both executables and creates `SHA256SUMS`.
5. Publishes a GitHub Release only when both platform jobs pass.

The public downloads appear under **Releases → RouteDoctor v0.3.1 → Assets**:

Release page: <https://github.com/imammbgn/RouteDoctor/releases>.

```text
routedoctor-windows-amd64.exe
routedoctor-linux-amd64
SHA256SUMS
```

Windows users can rename the downloaded executable to `routedoctor.exe` to match
the pairing command printed by attack mode. No build tools are required on the
download machine.

## Notes and later versions

Custom release notes live in `docs/releases/<tag>.md`. If no custom notes exist,
the workflow uses a short download guide.

For a later version, update the package version in `Cargo.toml`, run `cargo check`
to refresh the root package entry in `Cargo.lock`, commit and push those changes,
then push a matching tag. A tag containing `-`, such as `v0.4.0-beta.1`, is marked
as a prerelease automatically. Existing releases are not overwritten by a rerun.

Repository or organization policies can restrict Actions or token permissions.
If the publish job is denied, inspect that job's log and the repository Actions
settings; build jobs use read access and only the publish job requests
`contents: write`.

Reference: [GitHub CLI release create](https://cli.github.com/manual/gh_release_create).

## Workflow validation status

The workflow can be parsed and its embedded scripts checked locally. The local
Rust tests and Linux/Windows GNU builds have passed. The GitHub-hosted workflow,
including the native Windows MSVC build and smoke test, must run after the first
push; it is not described as verified before that run.
