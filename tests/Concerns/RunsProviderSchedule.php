<?php

namespace Tests\Concerns;

use Illuminate\Console\Scheduling\CallbackEvent;
use Illuminate\Console\Scheduling\Event;
use Illuminate\Console\Scheduling\Schedule;

trait RunsProviderSchedule
{
    /** Run one of the application's scheduled tasks now, as the scheduler would. */
    protected function runScheduled(string $name): Event
    {
        $event = collect(app(Schedule::class)->events())->sole(static fn (Event $event): bool => $event->description === $name);
        $this->assertInstanceOf(CallbackEvent::class, $event);
        $event->run($this->app);

        return $event;
    }
}
