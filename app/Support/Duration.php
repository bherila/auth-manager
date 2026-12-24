<?php

namespace BWH\AuthManager\Support;

/** A length of time inside a sentence, in the reader's language: "expires in :duration". */
final class Duration
{
    public static function days(int $days): string
    {
        return trans_choice(':count day|:count days', $days);
    }

    public static function minutes(int $minutes): string
    {
        return trans_choice(':count minute|:count minutes', $minutes);
    }
}
