# Async.Core

**English** | [Italiano](AsyncCore.it.md)

The `Async.Core` unit (`src/Async.Core.pas`) provides promises and asynchronous operations built on the RTL thread pool. It supports callbacks on either the main thread or the thread that completes an operation, as well as cancellation, waits with timeouts, combinators, retries, timeouts and delays. IAMClient4D uses it for all its `*Async` methods, which return either `IAsyncPromise<T>` or `IAsyncVoidPromise` (see [Core.md](Core.md)). Async.Core depends only on the RTL, so you can also use it independently of IAMClient4D. For changes since 2.x, see [MIGRATION_3.1.md, section 7](../MIGRATION_3.1.md#7-asynccore).

The enumerations are scoped (`{$SCOPEDENUMS ON}`), so their values must be qualified, as in `TAsyncCallbackDispatchMode.dmInline` and `TAsyncOperationState.Completed`.

## Contents

- [Starting a task](#starting-a-task)
- [Promises](#promises)
- [Callback order](#callback-order)
- [Dispatch modes](#dispatch-modes)
- [Operations](#operations)
- [Waiting](#waiting)
- [Cancellation](#cancellation)
- [Errors](#errors)
- [Completion sources](#completion-sources)
- [Combinators](#combinators)
- [Retry](#retry)
- [Timeouts and delays](#timeouts-and-delays)
- [Exceptions](#exceptions)
- [Thread-safety and lifetime](#thread-safety-and-lifetime)

## Starting a task

`TAsyncCore` is the entry point for the library. It is a sealed class that exposes only class methods.

| Method | Description |
|--------|-------------|
| `New<T>(ATask): IAsyncPromise<T>` | Creates a promise for a function task. Execution starts only when `Run` is called |
| `New(ATask): IAsyncVoidPromise` | Creates a promise for a procedure task |
| `FromOperation<T>(AOperation): IAsyncPromise<T>` | Wraps an operation completed elsewhere in a promise (see [Completion sources](#completion-sources)). Passing `nil` raises `EArgumentNilException` |
| `Run<T>(OnAsyncTask, OnSuccess = nil, OnError = nil, OnFinally = nil, ADispatchMode = dmSynchronize): IAsyncOperation<T>` | Starts a function task immediately, with callbacks supplied as parameters |
| `Run(OnAsyncTask, OnSuccess = nil, OnError = nil, OnFinally = nil, ADispatchMode = dmSynchronize): IAsyncOperation` | Starts a procedure task immediately, with callbacks supplied as parameters |

Tasks run on the RTL thread pool through `TTask.Run`, using `TThreadPool.Default` or `TAsyncCore.ThreadPool` if one has been configured (see [Running in a DLL](#running-in-a-dll)). Each task receives its own operation, which it can use to check whether cancellation has been requested:

| Type | Signature |
|------|-----------|
| `TAsyncCoreFunctionTask<T>` | `function(const AOperationController: IAsyncOperation): T` |
| `TAsyncCoreProcedureTask` | `procedure(const AOperationController: IAsyncOperation)` |
| `TAsyncCoreSuccessCallback<T>` | `procedure(const ATaskResult: T)` |
| `TAsyncCoreProcedureSuccessCallback` | `procedure` |
| `TAsyncCoreErrorCallback` | `procedure(const AException: Exception)` |
| `TAsyncCoreFinallyCallback`, `TAsyncCoreCancelledCallback` | `procedure` |
| `TAsyncCoreContinuationFunc<T, TResult>` | `function(const AValue: T): TResult` |
| `TAsyncCoreRetryPredicate` | `function(const AException: Exception): Boolean` |
| `TAsyncExceptionCloner` | `function(const ASource: Exception): Exception` |

## Promises

Both `IAsyncPromise<T>` and `IAsyncVoidPromise` let you configure callbacks before starting the task with `Run`.

| Method | Description |
|--------|-------------|
| `OnSuccess(ACallback)` | Invoked with the result on success (without a result for `IAsyncVoidPromise`) |
| `OnError(ACallback)` | Invoked with the exception if the task fails |
| `OnFinally(ACallback)` | Invoked after every outcome: success, failure or cancellation |
| `DispatchMode(AMode)` | Controls how all callbacks are dispatched. Defaults to `dmSynchronize` |
| `Run` | Starts the task and returns `IAsyncOperation<T>` (or `IAsyncOperation` for `IAsyncVoidPromise`) |

Each `On*` method stores a single callback. Calling the same method again replaces the previous callback. Every call to `Run` starts a new task; calling it without a task raises `EArgumentNilException`.

<!-- snippet ver=3.0 kind=body ctx=async,ui -->
```delphi
var LOperation := TAsyncCore.New<Integer>(
  function(const AOperation: IAsyncOperation): Integer
  begin
    Result := 0;
    for var I := 1 to 1000 do
    begin
      if AOperation.IsCancellationRequested then
        raise EAsyncCancelException.Create; // ends as Cancelled
      Inc(Result, I);
    end;
  end)
  .OnSuccess(
    procedure(const AValue: Integer)
    begin
      ShowMessage('Sum: ' + AValue.ToString);
    end)
  .OnError(
    procedure(const AException: Exception)
    begin
      ShowMessage('Error: ' + AException.Message); // do not free or keep AException
    end)
  .OnFinally(
    procedure
    begin
      ShowMessage('Done'); // also after a cancellation
    end)
  .DispatchMode(TAsyncCallbackDispatchMode.dmQueue)
  .Run;

// e.g. from a Cancel button
LOperation.Cancel;
```

## Callback order

For tasks started with `Run` or `New`, the callback sequence depends on the outcome of the operation:

| Outcome | Order |
|---------|-------|
| Completed | `OnSuccess`, `OnCompletion` callbacks, waiters released, `OnFinally` |
| Faulted | `OnError` (or `OnUnhandledError`), `OnCompletion` callbacks, waiters released, `OnFinally` |
| Cancelled | `OnCompletion` callbacks, waiters released, `OnFinally`. Neither `OnSuccess` nor `OnError` |

The `OnCancelled` handlers run in response to a call to `Cancel`, rather than when the operation reaches the Cancelled state. `WaitForResult` and `WaitForCompletion` may return before `OnFinally` has run. With `dmQueue`, they may also return before the queued callbacks have been executed.

## Dispatch modes

`TAsyncCallbackDispatchMode` determines where and how callbacks are executed:

| Mode | How | On the main thread |
|------|-----|--------------------|
| `dmSynchronize` (default) | Uses `TThread.Synchronize`. The completing thread waits until the main thread has executed the callback | Executes immediately within the call that ends the operation, for example `Cancel` on the result of `WhenAll` |
| `dmQueue` | Uses `TThread.ForceQueue` to queue the callback on the main thread without blocking the completing thread | Always queued for the next iteration of the message loop, never executed inside `Cancel`, `TrySetResult` or `OnCompletion` |
| `dmInline` | Executes on the thread that completes the operation, whether it is a pool thread or the thread calling `Cancel` or `TrySetResult` | Does not require the main thread |

Choosing a dispatch mode depends on the type of application:

| Application | Mode | Notes |
|-------------|------|-------|
| VCL, FMX | `dmSynchronize` or `dmQueue` | Callbacks can access the UI. With `dmQueue`, pool threads do not have to wait while the UI is busy |
| Console, service, DMVC server, other code without a message loop | `dmInline` | Callbacks must be thread-safe and must not access the UI |

In applications without a message loop, a `dmSynchronize` callback blocks its pool thread, whereas a `dmQueue` callback is never executed unless the main thread processes the queue. The main thread can do this by calling `CheckSynchronize` or by waiting with `WaitForCompletion` or `WaitForResult`, both of which process the queue.

A callback queued with `dmQueue` after the main thread has stopped processing the queue will never run. This can happen when calling `Cancel` during shutdown, in the main form's `OnDestroy` handler or in a `finalization` section. Complete or cancel outstanding operations while the message loop is still running, for example in `OnClose`.

<!-- snippet ver=3.0 kind=body ctx=async -->
```delphi
// Console: OnSuccess on a pool thread, the main thread waits
var LOperation := TAsyncCore.Run<string>(
  function(const AOperation: IAsyncOperation): string
  begin
    Result := 'done';
  end,
  procedure(const AValue: string)
  begin
    Writeln('OnSuccess: ', AValue);
  end,
  nil, nil, TAsyncCallbackDispatchMode.dmInline);
try
  Writeln(LOperation.WaitForResult(5000));
except
  on E: EAsyncTimeoutException do
    Writeln('Still running after 5 s');
end;
```

## Operations

`Run` and the other `TAsyncCore` methods return an `IAsyncOperation`. All members of this interface are thread-safe.

| Member | Description |
|--------|-------------|
| `Cancel` | Requests cancellation (see [Cancellation](#cancellation)). Has no effect if the operation is already in a terminal state or cancellation has already been requested |
| `IsCancellationRequested: Boolean` | |
| `OnCancelled(ACallback)` | Supports multiple handlers, using the operation's dispatch mode. If cancellation has already been requested, the handler is dispatched immediately. If the operation is already final without cancellation, the handler never runs |
| `OnCompletion(ACallback)` | Invoked once the operation reaches a terminal state, regardless of the outcome, using its dispatch mode. If it is already final, the handler is dispatched immediately |
| `WaitForCompletion(ATimeout = INFINITE, ARaiseOnError = False): TAsyncOperationState` | See [Waiting](#waiting) |
| `State` / `GetState` | `TAsyncOperationState` |

`IAsyncOperation<T>` extends the interface with methods for accessing the result and exception:

| Member | Description |
|--------|-------------|
| `WaitForResult(ATimeout = INFINITE): T` | See [Waiting](#waiting) |
| `TryWaitForResult(ATimeout; out AResult): Boolean` | Waits up to `ATimeout`. Returns `False` if the operation is still running, has failed or has been cancelled. Never raises an exception |
| `TryGetResult(out AResult): Boolean` | Returns immediately, with `True` only if the operation is Completed |
| `GetException: Exception` | Returns a copy of the exception, owned by the caller and requiring explicit release, or `nil` if the operation has not faulted |

`TAsyncOperationState` defines five states: `Pending` (created but not yet started), `Running`, `Completed`, `Faulted` and `Cancelled`. The last three are terminal states. Once an operation reaches one of them, its state cannot change again.

## Waiting

| Call | Completed | Faulted | Cancelled | Timeout |
|------|-----------|---------|-----------|---------|
| `WaitForCompletion(T)` | returns `Completed` | returns `Faulted` | returns `Cancelled` | `EAsyncTimeoutException` |
| `WaitForCompletion(T, True)` | returns `Completed` | raises a copy of the exception | returns `Cancelled` | `EAsyncTimeoutException` |
| `WaitForResult(T)` | the result | raises a copy of the exception | `EAsyncCancelException` | `EAsyncTimeoutException` |
| `TryWaitForResult(T, R)` | `True` | `False` | `False` | `False` |

The timeout is expressed in milliseconds and defaults to `INFINITE`. When called from the main thread, the wait processes `Synchronize` and `Queue` callbacks by calling `CheckSynchronize` in 10 ms intervals. This allows callbacks dispatched through `dmSynchronize` or `dmQueue` to execute during the wait without deadlocking it. On other threads, the wait blocks on an event.

A timeout only ends the wait; it does not cancel the underlying operation.

## Cancellation

Cancellation is a request rather than an unconditional termination of the task. Its effect depends on the type of operation:

| Operation | Effect of `Cancel` |
|-----------|--------------------|
| `Run`, `New` | Cooperative cancellation. If requested before the task starts, the operation becomes Cancelled without executing the task. While running, the task checks `IsCancellationRequested` and raises `EAsyncCancelException` to end as Cancelled. A normal return produces Completed; any other exception produces Faulted |
| `ContinueWith`, `WhenAll`, `WhenAny`, `RunWithTimeout` | The operation is cancelled immediately, and the request is forwarded to its dependencies |
| `Delay`, `CreateCancellationTokenWithTimeout` | The operation is cancelled immediately and the timer is disposed of. Callbacks are dispatched from a pool thread, never from within `Cancel` |
| `RunWithRetry` | Cancellation is cooperative during an attempt, as with `Run`. Between attempts, the operation is cancelled immediately, the timer is disposed of and callbacks are dispatched from a pool thread |
| `FromOperation` | Forwards the request to the underlying operation and completes when that operation does |
| Completion source | Only the `OnCancelled` handlers run. The producer is responsible for completing the operation, for example with `TrySetCancelled` |

Calling `Cancel` does not raise an exception in the caller. `EAsyncCancelException` is raised by `WaitForResult` when the operation has been cancelled, or by the task itself.

## Errors

- If a task raises an exception, the operation enters the Faulted state. `OnError` receives the original exception object, which is owned by the operation. Do not free it or retain a reference to it after the callback returns.
- **When no `OnError` handler is registered**: the exception is passed to `TAsyncCore.OnUnhandledError`, if assigned, using the operation's dispatch mode. This applies to `Run`, `New`, `FromOperation`, `RunWithRetry` and the task executed by `RunWithTimeout`, even if the caller is waiting for the result. Completion sources and the operations returned by `ContinueWith`, `WhenAll` and `WhenAny` do not report errors through this handler.
- **Exceptions raised by callbacks** (`OnSuccess`, `OnError`, `OnFinally`, `OnCompletion`, `OnCancelled`) do not propagate to the dispatching thread or change the operation's state. They are passed to `OnUnhandledError`. If no handler is assigned, they are passed to `ApplicationHandleException` (VCL/FMX) when the callback runs on the main thread; otherwise they are discarded. Exceptions raised by `OnUnhandledError` itself are ignored.
- **Exception copies**: because the operation owns the original exception, `WaitForResult`, `WaitForCompletion(..., True)` and `GetException` return or raise copies. Without a registered cloner, a copy preserves only the exception class, message and `HelpContext`. `IAMClient4D.Exceptions` registers a cloner for `EIAM4DException`, ensuring that the library's exceptions retain all their fields.

| Member | Description |
|--------|-------------|
| `class property OnUnhandledError: TAsyncCoreErrorCallback` | Global handler invoked on the callback's thread (a pool thread with `dmInline`). Set it at startup |
| `RegisterExceptionCloner(AClass, ACloner)` | Registers a cloner for `AClass` and its descendants. The most specific registered ancestor takes precedence. Pass `nil` to remove a registration. If the cloner raises an exception or returns `nil`, the default copying behaviour is used. Register cloners at startup |

<!-- snippet ver=3.0 kind=decl ctx=async -->
```delphi
type
  EServiceError = class(Exception)
  public
    Code: Integer;
  end;

procedure ConfigureAsyncErrors;
begin
  // Copies handed out by WaitForResult and GetException keep Code
  TAsyncCore.RegisterExceptionCloner(EServiceError,
    function(const ASource: Exception): Exception
    var
      LCopy: EServiceError;
    begin
      LCopy := EServiceError.Create(ASource.Message);
      LCopy.Code := EServiceError(ASource).Code;
      Result := LCopy;
    end);

  // Faults without OnError, and exceptions raised by callbacks
  TAsyncCore.OnUnhandledError :=
    procedure(const AException: Exception)
    begin
      Writeln(ErrOutput, AException.ClassName, ': ', AException.Message);
    end;
end;
```

## Completion sources

`TAsyncTaskCompletionSource<T>` (`IAsyncTaskCompletionSource<T>`) and `TAsyncTaskCompletionSource` (`IAsyncTaskCompletionSource`) allow callback-based or event-based APIs to be represented as asynchronous operations. Both are thread-safe and should be held through their interfaces.

| Member | Description |
|--------|-------------|
| `Create(ADispatchMode = dmQueue)` | Sets the dispatch mode for callbacks registered on `Operation` |
| `Operation` | Returns the operation to expose to callers |
| `TrySetResult(AValue)` / `TrySetResult` | Completes the operation successfully. Returns `False` if it is already final |
| `TrySetException(AException)` | Ends the operation as Faulted. Always takes ownership of `AException`, freeing it if the operation is already final |
| `TrySetCancelled` | Ends the operation as Cancelled |
| `SetResult`, `SetException`, `SetCancelled` | Equivalent to the corresponding `Try*` methods, but raise `EAsyncException` if the operation is already final |

Callbacks registered on `Operation` are dispatched from the thread that calls `Try*` or `Set*`. To use promise callbacks instead, wrap the operation with `FromOperation`. This does not block a thread while waiting for completion, and cancellation does not raise an exception.

<!-- snippet ver=3.0 kind=body ctx=async -->
```delphi
var LSource: IAsyncTaskCompletionSource<string> :=
  TAsyncTaskCompletionSource<string>.Create(TAsyncCallbackDispatchMode.dmInline);
// Cancel on the promise operation is forwarded here: the producer decides how to end it
LSource.Operation.OnCancelled(
  procedure
  begin
    LSource.TrySetCancelled;
  end);

TAsyncCore.FromOperation<string>(LSource.Operation)
  .OnSuccess(
    procedure(const AValue: string)
    begin
      Writeln('Received ', AValue);
    end)
  .DispatchMode(TAsyncCallbackDispatchMode.dmInline)
  .Run;

// Later, e.g. from an event handler
LSource.TrySetResult('value');
```

## Combinators

Combinators do not depend on the main thread. Their internal continuations run on the thread that completes the source operation or on a pool thread. `ADispatchMode`, which defaults to `dmSynchronize`, controls how callbacks registered on the returned operation (`OnCompletion`, `OnCancelled`) are dispatched.

The returned operation does not expose `OnSuccess`. To handle the result, wrap it with `FromOperation(...)`, call `TryGetResult` from an `OnCompletion` callback, or wait for completion.

| Method | Result |
|--------|--------|
| `ContinueWith<T, TResult>(AOperation, AContinuation, ADispatchMode)` | Runs `AContinuation` on a pool thread, passing it the result of `AOperation`. If the source fails, the returned operation becomes Faulted with a copy of the exception; if the source is cancelled, it becomes Cancelled. If the continuation raises `EAsyncCancelException`, the returned operation also becomes Cancelled |
| `WhenAll<T>(AOperations, ADispatchMode)` | Returns the results in the order of `AOperations`. The first failure or cancellation ends the returned operation immediately (with a copy of the exception on failure); the remaining operations continue. An empty input completes successfully with an empty array |
| `WhenAny<T>(AOperations, ADispatchMode)` | Returns the outcome of the first operation to finish, whether it succeeds, fails or is cancelled. The remaining operations continue. An empty input produces a Faulted operation (`EAsyncException`) |

Calling `Cancel` on the returned operation cancels it immediately and forwards the cancellation request to the operations on which it depends.

<!-- snippet ver=3.0 kind=body ctx=async -->
```delphi
var LA := TAsyncCore.Run<Integer>(
  function(const AOperation: IAsyncOperation): Integer
  begin
    Result := 1;
  end);
var LB := TAsyncCore.Run<Integer>(
  function(const AOperation: IAsyncOperation): Integer
  begin
    Result := 2;
  end);
var LSum := TAsyncCore.ContinueWith<TArray<Integer>, Integer>(
  TAsyncCore.WhenAll<Integer>([LA, LB], TAsyncCallbackDispatchMode.dmInline),
  function(const AValues: TArray<Integer>): Integer
  begin
    Result := 0;
    for var LValue in AValues do
      Inc(Result, LValue);
  end,
  TAsyncCallbackDispatchMode.dmInline);
Writeln(LSum.WaitForResult(10000)); // 3
```

## Retry

`RunWithRetry<T>(ATask, AMaxRetries = 3, AInitialDelay = 1000, ABackoffStrategy = Exponential, AMaxDelay = 30000, AShouldRetry = nil, ADispatchMode = dmSynchronize): IAsyncOperation<T>`

- The task runs once initially and can be retried up to `AMaxRetries` times. A value of 0 allows a single attempt. If `AMaxRetries` is negative, the call raises `EArgumentOutOfRangeException`.
- Each attempt runs as a thread-pool task. Between attempts, a shared timer thread manages the delay without blocking a pool thread.
- A failed attempt is retried unless `AShouldRetry` returns `False`. `EAsyncCancelException` and exceptions raised after a call to `Cancel` are never retried; in both cases, the operation ends as Cancelled. If `AShouldRetry` itself raises an exception, the operation ends as Faulted with that exception.
- Once all retries have been exhausted, the operation ends as Faulted with the exception from the last attempt.
- `ADispatchMode` sets the dispatch mode of the returned operation, which is also the operation passed to `ATask`.

The delay before retry `n` (where 0 is the first retry) is calculated as follows and capped at `AMaxDelay`:

| `TBackoffStrategy` | Delay |
|--------------------|-------|
| `Fixed` | `AInitialDelay` |
| `Linear` | `AInitialDelay * (n + 1)` |
| `Exponential` | `AInitialDelay * 2^n` |
| `ExponentialJitter` | Exponential delay (capped), randomised to between 50% and 100% of that value |

<!-- snippet ver=3.0 kind=body ctx=async -->
```delphi
var LOperation := TAsyncCore.RunWithRetry<string>(
  function(const AOperation: IAsyncOperation): string
  begin
    Result := 'status'; // e.g. an HTTP call that may fail
  end,
  3, 500, TBackoffStrategy.ExponentialJitter, 10000,
  function(const AException: Exception): Boolean
  begin
    Result := not (AException is EArgumentException); // not worth retrying
  end,
  TAsyncCallbackDispatchMode.dmInline);
Writeln(LOperation.WaitForResult);
```

## Timeouts and delays

A single shared timer thread manages `Delay`, `RunWithTimeout`, `CreateCancellationTokenWithTimeout` and the intervals between attempts in `RunWithRetry`. When a timer fires, its work is executed on a pool thread.

Timers that are still pending during unit finalization never fire. Associated delays and pending retry waits end as `Cancelled` without invoking callbacks, and the resources they hold are released (see [End of the program](#end-of-the-program)).

| Method | Description |
|--------|-------------|
| `RunWithTimeout<T>(ATask, ATimeoutMs, ADispatchMode = dmSynchronize)` | Runs `ATask`. If `ATimeoutMs` elapses first, the returned operation becomes Faulted with `EAsyncTimeoutException` (`Operation timed out after N ms`) and `Cancel` is called on the task, which should check `IsCancellationRequested`. Otherwise, the returned operation reflects the task's outcome, with a copy of any exception. `ADispatchMode` applies to both the returned operation and the task operation. At timeout, the task's `OnCancelled` handlers are dispatched from a pool thread; if the main thread does not process `Synchronize` callbacks, use `dmInline` or `dmQueue` |
| `Delay(AMilliseconds, ADispatchMode = dmSynchronize): IAsyncOperation` | Completes after the specified delay. With `INFINITE`, it never completes on its own. A call to `Cancel` before completion always takes precedence and ends the operation as Cancelled |
| `CreateCancellationTokenWithTimeout(ATimeoutMs, ADispatchMode = dmSynchronize)` | Creates a `Delay` to use as a timeout token. Cancel the token to dispose of its timer early |
| `LinkCancellationToken(AOperation, AToken)` | Calls `AOperation.Cancel` when `AToken` completes (expires). Cancelling the token itself has no effect on the linked operation. The link is removed when either operation ends; the token is not cancelled because other operations may still depend on it. If `AOperation` is already final, nothing happens |
| `PendingTimerCount: Integer` | Number of timers currently pending in the timer thread (for diagnostics) |
| `JitterRandom: UInt64` | Returns a random value for retry jitter, as used by `ExponentialJitter`. Thread-safe, seeded per process and independent of `RandSeed`. Not suitable for cryptographic use |

<!-- snippet ver=3.0 kind=body ctx=async -->
```delphi
var LOperation := TAsyncCore.RunWithTimeout<string>(
  function(const AOperation: IAsyncOperation): string
  begin
    while not AOperation.IsCancellationRequested do
      Sleep(50); // long work, checking for cancellation
    raise EAsyncCancelException.Create;
  end, 2000, TAsyncCallbackDispatchMode.dmInline);
try
  LOperation.WaitForResult;
except
  on E: EAsyncTimeoutException do
    Writeln(E.Message); // Operation timed out after 2000 ms
end;

// Completes after 1 s, callbacks on a pool thread
TAsyncCore.Delay(1000, TAsyncCallbackDispatchMode.dmInline).OnCompletion(
  procedure
  begin
    Writeln('One second later');
  end);
```

To apply a timeout to any operation, create a timeout token and link it to that operation:

<!-- snippet ver=3.0 kind=body ctx=async -->
```delphi
var LOperation := TAsyncCore.Run(
  procedure(const AOperation: IAsyncOperation)
  begin
    while not AOperation.IsCancellationRequested do
      Sleep(50);
  end);
var LToken := TAsyncCore.CreateCancellationTokenWithTimeout(10000, TAsyncCallbackDispatchMode.dmInline);
TAsyncCore.LinkCancellationToken(LOperation, LToken); // Cancel after 10 s
```

## Exceptions

| Class | Raised by |
|-------|-----------|
| `EAsyncException` | Base exception class. Also raised by `Set*` on a completed source, by an operation completed without a result, and by `WhenAny` with no operations |
| `EAsyncCancelException` | Raised by `WaitForResult` on a cancelled operation (`Asynchronous operation was cancelled`). Raise it within a task to end the operation as Cancelled |
| `EAsyncTimeoutException` | Raised when a wait times out (`Operation timed out`) or by `RunWithTimeout` (`Operation timed out after N ms`) |

## Thread-safety and lifetime

- Operations and completion sources are thread-safe. Promises are not: configure a promise on a single thread before calling `Run`.
- Operations are exposed through interfaces. A running task retains a reference to its operation, so the caller can release its own reference safely. Callbacks registered on an operation are released when the operation ends.
- `OnUnhandledError`, `RegisterExceptionCloner` and `ThreadPool` affect the entire library. Configure them at startup.
- `TAsyncOperationController` and `TAsyncOperationController<T>` implement the operation interfaces. Subclasses can complete their operations through the protected methods `TrySetResult`, `TryComplete` and `SignalCompletion`. `TAsyncCorePromise<T>`, `TAsyncCoreVoidPromise` and `TAsyncRetryOperation<T>` are implementation classes; use `TAsyncCore` instead of instantiating them directly.

### End of the program

In an EXE, the RTL waits for outstanding thread-pool tasks after Async.Core has been finalized. These tasks, as well as any other threads that outlive the unit, may still call its methods. During finalization, Async.Core waits up to 3 seconds for threads currently accessing the timer infrastructure or exception-cloner registry before releasing those resources. Once the unit has been closed, the following rules apply:

- Pending timers never fire. Any associated `Delay`, timeout token or `RunWithRetry` operation waiting for its next attempt ends as `Cancelled`, releasing threads waiting for it. In particular, a task waiting indefinitely can resume, allowing the RTL to finish shutting down the application. No callbacks are invoked: this includes `OnCompletion`, `OnCancelled` and `OnError`, as well as the continuations used by `ContinueWith`, `WhenAll`, `WhenAny`, `FromOperation` and `LinkCancellationToken`, which no longer complete. User code must not execute during finalization or under the loader lock of a DLL being unloaded. The task associated with a pending `RunWithRetry` is released. For `RunWithTimeout`, only the timer is discarded; the operation completes when its task ends. If your application relies on these callbacks, ensure that the operations finish before shutdown.
- Subsequent calls to `Delay` and `CreateCancellationTokenWithTimeout` return an operation that is already `Cancelled`. If an attempt in `RunWithRetry` fails, the operation ends as `Faulted` with that exception, without retrying. `RunWithTimeout` executes its task without enforcing the timeout.
- `GetException`, `WaitForResult` and `WaitForCompletion` preserve only the exception class, message and `HelpContext` when copying an exception, since the cloners are no longer available. `RegisterExceptionCloner` has no effect, and `PendingTimerCount` returns `0`.
- If a thread does not leave one of these calls within 3 seconds, the affected resources remain allocated. This can happen when the host of a DLL exits without calling `FreeLibrary`: the system may already have terminated DLL threads while they were inside these calls. Finalization stops the timer thread and continues without waiting more than 1 second for any lock that such a thread might hold, preventing shutdown from hanging there.

The other units in the library that maintain global state follow the same shutdown pattern. These include the shared JWKS providers, discovery cache, HTTP client factory, app redirect registry, `OpenURLHandler`, DMVC user providers, user management validator and OpenSSL loader. Finalization waits for calls already in progress, while subsequent calls find the unit closed (the CHANGELOG for 3.1.0 documents the behaviour of each unit). These units use `TIAM4DUnitGate` (`IAMClient4D.Common.UnitGate`) to coordinate shutdown. Async.Core maintains its own implementation of the same logic so that it continues to depend only on the RTL.

### Running in a DLL

All tasks started by Async.Core and IAMClient4D, including login, local server callbacks and background JWKS refreshes, run on `TAsyncCore.ThreadPool`. If this property is `nil` (the default), they use `TThreadPool.Default` instead.

When a DLL is unloaded (`DLL_PROCESS_DETACH`, under the loader lock), the RTL cannot wait for the threads in the default pool to finish. Instead, it terminates them using `TerminateThread`, leaving their objects allocated. A DLL leak report may therefore include objects such as `TQueueWorkerThread`, `TWorkStealingQueue` and `TLightweightEvent`.

Since the default pool cannot be freed externally, a DLL using the library should provide its own thread pool and release it before the host calls `FreeLibrary`. When called outside the DLL unload sequence, `TThreadPool.Destroy` can wait for its threads to finish.

| Member | Description |
|--------|-------------|
| `class property ThreadPool: TThreadPool` | Thread pool used by the library's tasks. `nil` selects `TThreadPool.Default`. The library never frees the configured pool |
| `RunTask(AProc): ITask` | Runs `AProc` on `ThreadPool` or on the default pool if none is configured. All tasks in the library are started through this method |

The following example shows how to initialise and release a DLL's thread pool, using functions that the host calls after `LoadLibrary` and before `FreeLibrary`:

<!-- snippet ver=3.0 kind=decl ctx=async uses=System.Threading -->
```delphi
var
  GPool: TThreadPool;

// Startup of the DLL, before any operation
procedure InitLibrary;
begin
  GPool := TThreadPool.Create;
  TAsyncCore.ThreadPool := GPool;
end;

// Before FreeLibrary: free the clients first (a Keycloak client stops its callback server and
// waits for the code exchange in progress), let every operation end, then release the pool
procedure BeforeUnload;
begin
  TAsyncCore.ThreadPool := nil;
  FreeAndNil(GPool);
end;
```

- Assign `ThreadPool` before starting the first operation and reset it to `nil` only after all operations have ended. The property is read once per task without locking, so the pool must remain alive for the lifetime of every task started on it.
- Release the pool only when no work remains. `TThreadPool.Destroy` waits for threads that are executing tasks, but queued tasks will never run. Their operations would therefore never complete, leaving any callers waiting for them blocked indefinitely.
- Make sure `PendingTimerCount` is `0`. If a timer fires after `ThreadPool := nil`, its work is submitted to the default pool again. Cancel any outstanding delays and timeout tokens before releasing the pool.
- The timer thread is separate from the thread pool. During DLL unload, Async.Core finalization lets it exit its loop and enter a waiting state before terminating it, with no resources left allocated or locks held by that thread. The timer thread is created only when the first `Delay`, `RunWithTimeout`, `RunWithRetry` wait or timeout token is requested; IAMClient4D itself does not use any of these.
- In a DLL, the first timer waits for the timer thread to start, so that the thread is running when the DLL is unloaded. This wait is normally brief, but lasts 1 second if the caller holds the loader lock, as happens when a timer is started during DLL initialization. In that case, the thread cannot start until the DLL has finished loading.
- The `tests/Async/DllUnload` tests load a DLL, execute tasks, a continuation and a `Delay`, then unload it. When the custom pool is released first, the DLL leak report is empty; when the default pool is used, leaks are reported. A host that exits without calling `FreeLibrary` shuts down as quickly as one that explicitly unloads the DLL. In 400 unloads immediately after creating the first timer, and in a failed DLL load after starting a timer, no hangs occur. A host that exits while DLL threads are still inside Async.Core also completes finalization.
