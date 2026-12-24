<?php

namespace BWH\AuthManager\Http\Controllers;

use BWH\AuthManager\Http\Requests\SaveRegisteredApplicationRequest;
use BWH\AuthManager\Models\RegisteredApplication;
use BWH\AuthManager\Models\User;
use BWH\AuthManager\Services\ApplicationIconLookup;
use BWH\AuthManager\Services\ApplicationIcons;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;

/** A provider administrator choosing an application's launcher icon (docs/application-registry.md, "Icons"). */
final class ApplicationIconAdminController extends Controller
{
    public function __construct(private readonly ApplicationIcons $icons, private readonly ApplicationIconLookup $lookup) {}

    /** The icons the application's own site offers. Nothing is stored. */
    public function lookup(RegisteredApplication $application): JsonResponse
    {
        return $this->noStore(['candidates' => $this->lookup->candidates($application)]);
    }

    public function import(Request $request, RegisteredApplication $application): JsonResponse
    {
        $input = $request->validate(['url' => ['required', 'string', 'max:2048', 'starts_with:https://']]);

        return $this->icon($this->icons->import($request, $this->actor($request), $application, $input['url']));
    }

    public function upload(Request $request, RegisteredApplication $application): JsonResponse
    {
        $request->validate(['icon' => ['required', 'file', 'max:1024', 'mimes:png,jpg,jpeg,gif,webp']]);
        $bytes = (string) file_get_contents((string) $request->file('icon')?->getRealPath());

        return $this->icon($this->icons->upload($request, $this->actor($request), $application, $bytes));
    }

    /** An HTTPS address the launcher loads directly. */
    public function update(Request $request, RegisteredApplication $application): JsonResponse
    {
        $input = $request->validate(['url' => SaveRegisteredApplicationRequest::rulesFor(false)['icon_url']]);
        abort_if(($input['url'] ?? null) === null, 422, __('Give an HTTPS address, or remove the icon.'));

        return $this->icon($this->icons->setUrl($request, $this->actor($request), $application, $input['url']));
    }

    public function destroy(Request $request, RegisteredApplication $application): JsonResponse
    {
        return $this->icon($this->icons->setUrl($request, $this->actor($request), $application, null));
    }

    private function icon(RegisteredApplication $application): JsonResponse
    {
        return $this->noStore(['icon' => ['url' => $application->icon_url, 'source' => $this->icons->source($application)]]);
    }

    /** @param array<string, mixed> $body */
    private function noStore(array $body): JsonResponse
    {
        return response()->json($body)->header('Cache-Control', 'private, no-store');
    }

    private function actor(Request $request): User
    {
        /** @var User $actor */
        $actor = $request->user();

        return $actor;
    }
}
