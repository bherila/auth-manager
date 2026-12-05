<?php

namespace Tests\Embedded;

use ArrayObject;
use Closure;
use Illuminate\Database\Connection;
use Illuminate\Database\Schema\Blueprint;

/**
 * A Blueprint that records every index, unique and foreign key name it compiles, with the name
 * each rename gives. Primary key names are left out: MySQL ignores them.
 */
final class NameRecordingBlueprint extends Blueprint
{
    /** @param  ArrayObject<int, string>  $names */
    public function __construct(private readonly ArrayObject $names, Connection $connection, string $table, ?Closure $callback = null)
    {
        parent::__construct($connection, $table, $callback);
    }

    /** @return list<string> */
    public function toSql(): array
    {
        $statements = parent::toSql();
        foreach ($this->commands as $command) {
            $name = $command->name === 'renameIndex' ? $command->to : $command->index;
            if (is_string($name) && $command->name !== 'primary' && $command->name !== 'dropPrimary') {
                $this->names[] = $name;
            }
        }

        return $statements;
    }
}
