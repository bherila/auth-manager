<?php

namespace BWH\AuthManager\Http\Controllers;

use BWH\AuthManager\Services\AuditLogBrowser;
use Carbon\CarbonImmutable;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Http\Response;
use Illuminate\Validation\Rule;
use Illuminate\Validation\ValidationException;
use Symfony\Component\HttpFoundation\StreamedResponse;

/** The audit log, read-only, for provider administrators (docs/audit-log.md). */
final class AuditLogController extends Controller
{
    /** The longest span one search or export may cover. */
    public const MAX_DAYS = 366;

    public const EXPORT_ROWS = 10000;

    public function __construct(private readonly AuditLogBrowser $browser) {}

    public function page(): Response
    {
        return response()->view('admin.audit-log')->header('Cache-Control', 'private, no-store');
    }

    public function index(Request $request): JsonResponse
    {
        $filters = $this->filters($request);
        $input = $request->validate([
            'before' => ['nullable', 'integer', 'min:1'],
            'limit' => ['nullable', 'integer', 'min:1', 'max:100'],
        ]);
        $limit = (int) ($input['limit'] ?? 50);
        $query = $this->browser->query($filters);
        if (isset($input['before'])) {
            $query->where('id', '<', (int) $input['before']);
        }
        $events = $query->orderByDesc('id')->limit($limit + 1)->get();
        $more = $events->count() > $limit;
        $events = $events->take($limit);

        return response()->json([
            'events' => $this->browser->present($events),
            'next_before' => $more ? (int) $events->last()?->id : null,
            'from' => $filters['from']->toDateString(),
            'to' => $filters['to']->toDateString(),
            'categories' => array_keys(AuditLogBrowser::CATEGORIES),
        ])->header('Cache-Control', 'private, no-store');
    }

    /** The same search as CSV, newest first, at most EXPORT_ROWS rows. */
    public function export(Request $request): StreamedResponse
    {
        $filters = $this->filters($request);
        $name = 'audit-log-'.$filters['from']->toDateString().'-to-'.$filters['to']->toDateString().'.csv';

        return response()->streamDownload(function () use ($filters): void {
            $out = fopen('php://output', 'w');
            fputcsv($out, ['id', 'time', 'event', 'category', 'succeeded', 'suspicious', 'reason', 'method', 'person_id', 'person', 'person_email', 'actor_id', 'actor', 'ip_address', 'user_agent', 'session', 'metadata'], escape: '');
            $written = 0;
            $before = null;
            while ($written < self::EXPORT_ROWS) {
                $page = $this->browser->query($filters)
                    ->when($before !== null, fn ($query) => $query->where('id', '<', $before))
                    ->orderByDesc('id')->limit(min(500, self::EXPORT_ROWS - $written))->get();
                if ($page->isEmpty()) {
                    break;
                }
                foreach ($this->browser->present($page) as $event) {
                    fputcsv($out, array_map(self::cell(...), [
                        $event['id'], $event['created_at'], $event['event'], $event['category'], $event['succeeded'] ? 'yes' : 'no',
                        $event['suspicious'] ? 'yes' : 'no', $event['reason'], $event['auth_method'],
                        $event['user']['id'] ?? null, $event['user']['name'] ?? null, $event['user']['email'] ?? $event['email'],
                        $event['actor']['id'] ?? null, $event['actor']['name'] ?? null,
                        $event['ip_address'], $event['user_agent'], $event['session'],
                        $event['metadata'] === null ? null : json_encode($event['metadata'], JSON_UNESCAPED_SLASHES),
                    ]), escape: '');
                }
                $written += $page->count();
                $before = (int) $page->last()->id;
            }
            fclose($out);
        }, $name, ['Content-Type' => 'text/csv; charset=utf-8', 'Cache-Control' => 'private, no-store']);
    }

    /** A spreadsheet must not read a recorded value as a formula. */
    private static function cell(mixed $value): string
    {
        $text = $value === null ? '' : (string) $value;

        return preg_match('/^[=+\-@\t\r]/', $text) ? "'".$text : $text;
    }

    /** @return array{q: ?string, category: ?string, outcome: string, from: CarbonImmutable, to: CarbonImmutable, subject: ?int, session_of: ?int} */
    private function filters(Request $request): array
    {
        $input = $request->validate([
            'q' => ['nullable', 'string', 'max:200'],
            'category' => ['nullable', 'string', Rule::in(array_keys(AuditLogBrowser::CATEGORIES))],
            'outcome' => ['nullable', 'string', Rule::in(AuditLogBrowser::OUTCOMES)],
            'from' => ['nullable', 'date_format:Y-m-d', 'after:2000-01-01', 'before:tomorrow +1 day'],
            'to' => ['nullable', 'date_format:Y-m-d', 'after:2000-01-01', 'before:tomorrow +1 day'],
            'subject' => ['nullable', 'integer', 'min:1'],
            'session_of' => ['nullable', 'integer', 'min:1'],
        ]);
        $to = isset($input['to']) ? CarbonImmutable::parse($input['to']) : CarbonImmutable::today();
        $from = isset($input['from']) ? CarbonImmutable::parse($input['from']) : $to->subDays(6);
        if ($from->greaterThan($to)) {
            throw ValidationException::withMessages(['from' => __('The start date must be on or before the end date.')]);
        }
        if ($from->diffInDays($to) >= self::MAX_DAYS) {
            throw ValidationException::withMessages(['from' => __('Search at most :count days at a time.', ['count' => self::MAX_DAYS])]);
        }

        return [
            'q' => $input['q'] ?? null,
            'category' => $input['category'] ?? null,
            'outcome' => $input['outcome'] ?? 'any',
            'from' => $from,
            'to' => $to,
            'subject' => isset($input['subject']) ? (int) $input['subject'] : null,
            'session_of' => isset($input['session_of']) ? (int) $input['session_of'] : null,
        ];
    }
}
