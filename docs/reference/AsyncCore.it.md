# Async.Core

<!-- Traduzione italiana di docs/reference/AsyncCore.md, allineata al commit 2291ad7. La fonte è il testo inglese: ogni modifica va fatta prima lì. -->

[English](AsyncCore.md) | **Italiano**

La unit `Async.Core` (`src/Async.Core.pas`) fornisce promise e operazioni asincrone basate sul thread pool della RTL. Le callback possono essere eseguite sul main thread oppure sul thread che completa l'operazione; sono supportati anche annullamento, attese con timeout, combinatori, retry, timeout e ritardi. IAMClient4D la usa per tutti i suoi metodi `*Async`, che restituiscono `IAsyncPromise<T>` o `IAsyncVoidPromise` (vedere [Core.md](Core.it.md)). Async.Core dipende solo dalla RTL, quindi si può usare anche indipendentemente da IAMClient4D. Per le modifiche rispetto alla 2.x, vedere [MIGRATION_3.1.md, sezione 7](../MIGRATION_3.1.it.md#7-asynccore).

Le enumerazioni sono scoped (`{$SCOPEDENUMS ON}`), quindi i loro valori vanno qualificati, come in `TAsyncCallbackDispatchMode.dmInline` e `TAsyncOperationState.Completed`.

## Indice

- [Avviare un task](#avviare-un-task)
- [Promise](#promise)
- [Ordine delle callback](#ordine-delle-callback)
- [Dispatch mode](#dispatch-mode)
- [Operazioni](#operazioni)
- [Attesa](#attesa)
- [Annullamento](#annullamento)
- [Errori](#errori)
- [Completion source](#completion-source)
- [Combinatori](#combinatori)
- [Retry](#retry)
- [Timeout e ritardi](#timeout-e-ritardi)
- [Eccezioni](#eccezioni)
- [Thread safety e ciclo di vita](#thread-safety-e-ciclo-di-vita)

## Avviare un task

`TAsyncCore` è il punto di ingresso della libreria: una classe sealed che espone solo metodi di classe.

| Metodo | Descrizione |
|--------|-------------|
| `New<T>(ATask): IAsyncPromise<T>` | Crea una promise per un task di tipo funzione. L'esecuzione parte solo alla chiamata di `Run` |
| `New(ATask): IAsyncVoidPromise` | Crea una promise per un task di tipo procedura |
| `FromOperation<T>(AOperation): IAsyncPromise<T>` | Racchiude in una promise un'operazione completata altrove (vedere [Completion source](#completion-source)). Passare `nil` solleva `EArgumentNilException` |
| `Run<T>(OnAsyncTask, OnSuccess = nil, OnError = nil, OnFinally = nil, ADispatchMode = dmSynchronize): IAsyncOperation<T>` | Avvia subito un task di tipo funzione, con le callback passate come parametri |
| `Run(OnAsyncTask, OnSuccess = nil, OnError = nil, OnFinally = nil, ADispatchMode = dmSynchronize): IAsyncOperation` | Avvia subito un task di tipo procedura, con le callback passate come parametri |

I task girano sul thread pool della RTL tramite `TTask.Run`, su `TThreadPool.Default` oppure su `TAsyncCore.ThreadPool`, se ne è stato configurato uno (vedere [Esecuzione in una DLL](#esecuzione-in-una-dll)). Ogni task riceve la propria operazione, con cui può controllare se è stato richiesto l'annullamento:

| Tipo | Firma |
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

## Promise

Sia `IAsyncPromise<T>` sia `IAsyncVoidPromise` permettono di configurare le callback prima di avviare il task con `Run`.

| Metodo | Descrizione |
|--------|-------------|
| `OnSuccess(ACallback)` | Chiamata con il risultato in caso di successo (senza risultato per `IAsyncVoidPromise`) |
| `OnError(ACallback)` | Chiamata con l'eccezione se il task fallisce |
| `OnFinally(ACallback)` | Chiamata dopo qualsiasi esito: successo, errore o annullamento |
| `DispatchMode(AMode)` | Stabilisce in che modo partono tutte le callback. Il valore predefinito è `dmSynchronize` |
| `Run` | Avvia il task e restituisce `IAsyncOperation<T>` (o `IAsyncOperation` per `IAsyncVoidPromise`) |

Ogni metodo `On*` memorizza una sola callback: chiamarlo di nuovo sostituisce quella precedente. Ogni chiamata a `Run` avvia un nuovo task; chiamarlo senza un task solleva `EArgumentNilException`.

<!-- snippet ver=3.0 kind=body ctx=async,ui -->
```delphi
var LOperation := TAsyncCore.New<Integer>(
  function(const AOperation: IAsyncOperation): Integer
  begin
    Result := 0;
    for var I := 1 to 1000 do
    begin
      if AOperation.IsCancellationRequested then
        raise EAsyncCancelException.Create; // termina come Cancelled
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
      ShowMessage('Error: ' + AException.Message); // non liberare né conservare AException
    end)
  .OnFinally(
    procedure
    begin
      ShowMessage('Done'); // anche dopo un annullamento
    end)
  .DispatchMode(TAsyncCallbackDispatchMode.dmQueue)
  .Run;

// ad es. da un pulsante di annullamento
LOperation.Cancel;
```

## Ordine delle callback

Per i task avviati con `Run` o `New`, la sequenza delle callback dipende dall'esito dell'operazione:

| Esito | Ordine |
|---------|-------|
| Completed | `OnSuccess`, callback `OnCompletion`, rilascio di chi è in attesa, `OnFinally` |
| Faulted | `OnError` (o `OnUnhandledError`), callback `OnCompletion`, rilascio di chi è in attesa, `OnFinally` |
| Cancelled | Callback `OnCompletion`, rilascio di chi è in attesa, `OnFinally`. Né `OnSuccess` né `OnError` |

I gestori `OnCancelled` vengono eseguiti in risposta a una chiamata a `Cancel`, non quando l'operazione raggiunge lo stato Cancelled. `WaitForResult` e `WaitForCompletion` possono tornare prima che `OnFinally` sia stato eseguito; con `dmQueue`, anche prima che siano state eseguite le callback accodate.

## Dispatch mode

`TAsyncCallbackDispatchMode` stabilisce dove e come vengono eseguite le callback:

| Modalità | Come | Sul main thread |
|------|-----|--------------------|
| `dmSynchronize` (predefinita) | Usa `TThread.Synchronize`. Il thread che completa l'operazione attende che il main thread abbia eseguito la callback | Eseguita subito, all'interno della chiamata che termina l'operazione, ad esempio `Cancel` sul risultato di `WhenAll` |
| `dmQueue` | Usa `TThread.ForceQueue` per accodare la callback sul main thread senza bloccare il thread che completa l'operazione | Sempre accodata per l'iterazione successiva del message loop, mai eseguita dentro `Cancel`, `TrySetResult` o `OnCompletion` |
| `dmInline` | Eseguita sul thread che completa l'operazione, che sia un thread del pool o il thread che chiama `Cancel` o `TrySetResult` | Non richiede il main thread |

La scelta della modalità dipende dal tipo di applicazione:

| Applicazione | Modalità | Note |
|-------------|------|-------|
| VCL, FMX | `dmSynchronize` o `dmQueue` | Le callback possono accedere alla UI. Con `dmQueue` i thread del pool non devono attendere mentre la UI è occupata |
| Console, servizio, server DMVC, altro codice senza message loop | `dmInline` | Le callback devono essere thread-safe e non devono accedere alla UI |

Nelle applicazioni senza message loop, una callback `dmSynchronize` blocca il proprio thread del pool, mentre una callback `dmQueue` non viene mai eseguita se il main thread non elabora la coda. Il main thread può farlo chiamando `CheckSynchronize` oppure attendendo con `WaitForCompletion` o `WaitForResult`, che elaborano entrambi la coda.

Una callback accodata con `dmQueue` dopo che il main thread ha smesso di elaborare la coda non verrà mai eseguita. Può succedere quando si chiama `Cancel` durante la chiusura dell'applicazione, nel gestore `OnDestroy` del form principale o in una sezione `finalization`. Le operazioni in sospeso vanno completate o annullate mentre il message loop è ancora attivo, ad esempio in `OnClose`.

<!-- snippet ver=3.0 kind=body ctx=async -->
```delphi
// Console: OnSuccess su un thread del pool, il main thread attende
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

## Operazioni

`Run` e gli altri metodi di `TAsyncCore` restituiscono un `IAsyncOperation`. Tutti i membri di questa interfaccia sono thread-safe.

| Membro | Descrizione |
|--------|-------------|
| `Cancel` | Richiede l'annullamento (vedere [Annullamento](#annullamento)). Non ha effetto se l'operazione è già in uno stato finale o se l'annullamento è già stato richiesto |
| `IsCancellationRequested: Boolean` | |
| `OnCancelled(ACallback)` | Ammette più gestori, che partono con la dispatch mode dell'operazione. Se l'annullamento è già stato richiesto, il gestore parte subito. Se l'operazione è già conclusa senza annullamento, il gestore non viene mai eseguito |
| `OnCompletion(ACallback)` | Chiamata quando l'operazione raggiunge uno stato finale, qualunque sia l'esito, con la sua dispatch mode. Se l'operazione è già conclusa, il gestore parte subito |
| `WaitForCompletion(ATimeout = INFINITE, ARaiseOnError = False): TAsyncOperationState` | Vedere [Attesa](#attesa) |
| `State` / `GetState` | `TAsyncOperationState` |

`IAsyncOperation<T>` estende l'interfaccia con i metodi per accedere al risultato e all'eccezione:

| Membro | Descrizione |
|--------|-------------|
| `WaitForResult(ATimeout = INFINITE): T` | Vedere [Attesa](#attesa) |
| `TryWaitForResult(ATimeout; out AResult): Boolean` | Attende fino a `ATimeout`. Restituisce `False` se l'operazione è ancora in corso, è fallita o è stata annullata. Non solleva mai eccezioni |
| `TryGetResult(out AResult): Boolean` | Ritorna subito, con `True` solo se l'operazione è Completed |
| `GetException: Exception` | Restituisce una copia dell'eccezione, di proprietà del chiamante, che deve liberarla esplicitamente, oppure `nil` se l'operazione non è terminata in Faulted |

`TAsyncOperationState` definisce cinque stati: `Pending` (creata ma non ancora avviata), `Running`, `Completed`, `Faulted` e `Cancelled`. Gli ultimi tre sono stati finali: una volta raggiunto uno di essi, lo stato dell'operazione non può più cambiare.

## Attesa

| Chiamata | Completed | Faulted | Cancelled | Timeout |
|------|-----------|---------|-----------|---------|
| `WaitForCompletion(T)` | restituisce `Completed` | restituisce `Faulted` | restituisce `Cancelled` | `EAsyncTimeoutException` |
| `WaitForCompletion(T, True)` | restituisce `Completed` | solleva una copia dell'eccezione | restituisce `Cancelled` | `EAsyncTimeoutException` |
| `WaitForResult(T)` | il risultato | solleva una copia dell'eccezione | `EAsyncCancelException` | `EAsyncTimeoutException` |
| `TryWaitForResult(T, R)` | `True` | `False` | `False` | `False` |

Il timeout è espresso in millisecondi e il valore predefinito è `INFINITE`. Sul main thread, l'attesa elabora le callback `Synchronize` e `Queue` chiamando `CheckSynchronize` a intervalli di 10 ms: così le callback che partono con `dmSynchronize` o `dmQueue` possono essere eseguite durante l'attesa senza che questa finisca in deadlock. Sugli altri thread, l'attesa si blocca su un evento.

Un timeout termina solo l'attesa: non annulla l'operazione sottostante.

## Annullamento

L'annullamento è una richiesta, non una terminazione incondizionata del task. Il suo effetto dipende dal tipo di operazione:

| Operazione | Effetto di `Cancel` |
|-----------|--------------------|
| `Run`, `New` | Annullamento cooperativo. Se richiesto prima che il task parta, l'operazione diventa Cancelled senza eseguire il task. Durante l'esecuzione, il task controlla `IsCancellationRequested` e solleva `EAsyncCancelException` per terminare come Cancelled. Un ritorno normale produce Completed; qualsiasi altra eccezione produce Faulted |
| `ContinueWith`, `WhenAll`, `WhenAny`, `RunWithTimeout` | L'operazione viene annullata subito e la richiesta viene inoltrata alle sue dipendenze |
| `Delay`, `CreateCancellationTokenWithTimeout` | L'operazione viene annullata subito e il timer viene eliminato. Le callback partono da un thread del pool, mai dall'interno di `Cancel` |
| `RunWithRetry` | Durante un tentativo l'annullamento è cooperativo, come con `Run`. Tra un tentativo e l'altro, l'operazione viene annullata subito, il timer viene eliminato e le callback partono da un thread del pool |
| `FromOperation` | Inoltra la richiesta all'operazione sottostante e si completa quando questa si completa |
| Completion source | Vengono eseguiti solo i gestori `OnCancelled`. Spetta al produttore completare l'operazione, ad esempio con `TrySetCancelled` |

La chiamata a `Cancel` non solleva eccezioni nel chiamante. `EAsyncCancelException` viene sollevata da `WaitForResult` quando l'operazione è stata annullata, oppure dal task stesso.

## Errori

- Se un task solleva un'eccezione, l'operazione passa allo stato Faulted. `OnError` riceve l'oggetto eccezione originale, che appartiene all'operazione: non va liberato e non se ne deve conservare un riferimento dopo il ritorno dalla callback.
- **Quando non è registrato un gestore `OnError`**: l'eccezione viene passata a `TAsyncCore.OnUnhandledError`, se assegnato, con la dispatch mode dell'operazione. Questo vale per `Run`, `New`, `FromOperation`, `RunWithRetry` e per il task eseguito da `RunWithTimeout`, anche se il chiamante sta attendendo il risultato. Le completion source e le operazioni restituite da `ContinueWith`, `WhenAll` e `WhenAny` non segnalano errori tramite questo gestore.
- **Le eccezioni sollevate dalle callback** (`OnSuccess`, `OnError`, `OnFinally`, `OnCompletion`, `OnCancelled`) non si propagano al thread da cui partono le callback e non cambiano lo stato dell'operazione. Vengono passate a `OnUnhandledError`; se nessun gestore è assegnato, vanno ad `ApplicationHandleException` (VCL/FMX) quando la callback gira sul main thread, altrimenti vengono scartate. Le eccezioni sollevate da `OnUnhandledError` stesso vengono ignorate.
- **Copie delle eccezioni**: poiché l'eccezione originale appartiene all'operazione, `WaitForResult`, `WaitForCompletion(..., True)` e `GetException` restituiscono o sollevano copie. Senza un cloner registrato, una copia conserva solo la classe dell'eccezione, il messaggio e `HelpContext`. `IAMClient4D.Exceptions` registra un cloner per `EIAM4DException`, così le eccezioni della libreria conservano tutti i loro campi.

| Membro | Descrizione |
|--------|-------------|
| `class property OnUnhandledError: TAsyncCoreErrorCallback` | Gestore globale chiamato sul thread della callback (un thread del pool con `dmInline`). Va impostato all'avvio |
| `RegisterExceptionCloner(AClass, ACloner)` | Registra un cloner per `AClass` e le sue discendenti. Prevale l'antenato registrato più specifico. Passare `nil` rimuove una registrazione. Se il cloner solleva un'eccezione o restituisce `nil`, si usa la copia predefinita. I cloner vanno registrati all'avvio |

<!-- snippet ver=3.0 kind=decl ctx=async -->
```delphi
type
  EServiceError = class(Exception)
  public
    Code: Integer;
  end;

procedure ConfigureAsyncErrors;
begin
  // Le copie restituite da WaitForResult e GetException conservano Code
  TAsyncCore.RegisterExceptionCloner(EServiceError,
    function(const ASource: Exception): Exception
    var
      LCopy: EServiceError;
    begin
      LCopy := EServiceError.Create(ASource.Message);
      LCopy.Code := EServiceError(ASource).Code;
      Result := LCopy;
    end);

  // Errori senza OnError ed eccezioni sollevate dalle callback
  TAsyncCore.OnUnhandledError :=
    procedure(const AException: Exception)
    begin
      Writeln(ErrOutput, AException.ClassName, ': ', AException.Message);
    end;
end;
```

## Completion source

`TAsyncTaskCompletionSource<T>` (`IAsyncTaskCompletionSource<T>`) e `TAsyncTaskCompletionSource` (`IAsyncTaskCompletionSource`) permettono di rappresentare come operazioni asincrone le API basate su callback o su eventi. Sono entrambe thread-safe e vanno referenziate tramite le loro interfacce.

| Membro | Descrizione |
|--------|-------------|
| `Create(ADispatchMode = dmQueue)` | Imposta la dispatch mode delle callback registrate su `Operation` |
| `Operation` | Restituisce l'operazione da esporre ai chiamanti |
| `TrySetResult(AValue)` / `TrySetResult` | Completa l'operazione con successo. Restituisce `False` se è già conclusa |
| `TrySetException(AException)` | Termina l'operazione come Faulted. Acquisisce sempre la proprietà di `AException` e la libera se l'operazione è già conclusa |
| `TrySetCancelled` | Termina l'operazione come Cancelled |
| `SetResult`, `SetException`, `SetCancelled` | Equivalenti ai corrispondenti metodi `Try*`, ma sollevano `EAsyncException` se l'operazione è già conclusa |

Le callback registrate su `Operation` partono dal thread che chiama `Try*` o `Set*`. Per usare invece le callback di una promise, si racchiude l'operazione con `FromOperation`: in questo modo nessun thread resta bloccato in attesa del completamento e l'annullamento non solleva eccezioni.

<!-- snippet ver=3.0 kind=body ctx=async -->
```delphi
var LSource: IAsyncTaskCompletionSource<string> :=
  TAsyncTaskCompletionSource<string>.Create(TAsyncCallbackDispatchMode.dmInline);
// Cancel sull'operazione della promise arriva qui: è il produttore a decidere come terminarla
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

// Più tardi, ad es. da un gestore di eventi
LSource.TrySetResult('value');
```

## Combinatori

I combinatori non dipendono dal main thread. Le loro continuazioni interne girano sul thread che completa l'operazione di origine o su un thread del pool. `ADispatchMode`, che per impostazione predefinita vale `dmSynchronize`, stabilisce come partono le callback registrate sull'operazione restituita (`OnCompletion`, `OnCancelled`).

L'operazione restituita non espone `OnSuccess`. Per gestire il risultato si può racchiuderla con `FromOperation(...)`, chiamare `TryGetResult` da una callback `OnCompletion` oppure attenderne il completamento.

| Metodo | Risultato |
|--------|--------|
| `ContinueWith<T, TResult>(AOperation, AContinuation, ADispatchMode)` | Esegue `AContinuation` su un thread del pool, passandole il risultato di `AOperation`. Se l'origine fallisce, l'operazione restituita diventa Faulted con una copia dell'eccezione; se l'origine viene annullata, diventa Cancelled. Se la continuazione solleva `EAsyncCancelException`, anche l'operazione restituita diventa Cancelled |
| `WhenAll<T>(AOperations, ADispatchMode)` | Restituisce i risultati nell'ordine di `AOperations`. Il primo errore o annullamento termina subito l'operazione restituita (con una copia dell'eccezione in caso di errore); le altre operazioni proseguono. Con un input vuoto si completa con successo, restituendo un array vuoto |
| `WhenAny<T>(AOperations, ADispatchMode)` | Restituisce l'esito della prima operazione che termina, che abbia successo, fallisca o venga annullata. Le altre operazioni proseguono. Un input vuoto produce un'operazione Faulted (`EAsyncException`) |

La chiamata a `Cancel` sull'operazione restituita la annulla subito e inoltra la richiesta di annullamento alle operazioni da cui dipende.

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

- Il task viene eseguito una prima volta e può essere ripetuto fino a `AMaxRetries` volte. Il valore 0 consente un solo tentativo. Se `AMaxRetries` è negativo, la chiamata solleva `EArgumentOutOfRangeException`.
- Ogni tentativo gira come task del thread pool. Tra un tentativo e l'altro, un thread timer condiviso gestisce l'attesa senza bloccare un thread del pool.
- Un tentativo fallito viene ripetuto, a meno che `AShouldRetry` restituisca `False`. `EAsyncCancelException` e le eccezioni sollevate dopo una chiamata a `Cancel` non portano mai a un nuovo tentativo: in entrambi i casi l'operazione termina come Cancelled. Se è `AShouldRetry` a sollevare un'eccezione, l'operazione termina come Faulted con quell'eccezione.
- Esauriti tutti i tentativi, l'operazione termina come Faulted con l'eccezione dell'ultimo tentativo.
- `ADispatchMode` imposta la dispatch mode dell'operazione restituita, che è anche l'operazione passata ad `ATask`.

L'attesa prima del retry `n` (dove 0 è il primo retry) si calcola come segue, con un massimo di `AMaxDelay`:

| `TBackoffStrategy` | Attesa |
|--------------------|-------|
| `Fixed` | `AInitialDelay` |
| `Linear` | `AInitialDelay * (n + 1)` |
| `Exponential` | `AInitialDelay * 2^n` |
| `ExponentialJitter` | Attesa esponenziale (con il massimo già applicato), resa casuale tra il 50% e il 100% di quel valore |

<!-- snippet ver=3.0 kind=body ctx=async -->
```delphi
var LOperation := TAsyncCore.RunWithRetry<string>(
  function(const AOperation: IAsyncOperation): string
  begin
    Result := 'status'; // ad es. una chiamata HTTP che può fallire
  end,
  3, 500, TBackoffStrategy.ExponentialJitter, 10000,
  function(const AException: Exception): Boolean
  begin
    Result := not (AException is EArgumentException); // inutile riprovare
  end,
  TAsyncCallbackDispatchMode.dmInline);
Writeln(LOperation.WaitForResult);
```

## Timeout e ritardi

Un unico thread timer condiviso gestisce `Delay`, `RunWithTimeout`, `CreateCancellationTokenWithTimeout` e gli intervalli tra i tentativi di `RunWithRetry`. Quando un timer scatta, il lavoro corrispondente viene eseguito su un thread del pool.

I timer ancora in sospeso durante la finalizzazione della unit non scattano mai. I ritardi associati e le attese di retry in sospeso terminano come `Cancelled` senza chiamare le callback, e le risorse che occupano vengono rilasciate (vedere [Fine del programma](#fine-del-programma)).

| Metodo | Descrizione |
|--------|-------------|
| `RunWithTimeout<T>(ATask, ATimeoutMs, ADispatchMode = dmSynchronize)` | Esegue `ATask`. Se `ATimeoutMs` scade prima, l'operazione restituita diventa Faulted con `EAsyncTimeoutException` (`Operation timed out after N ms`) e sul task viene chiamato `Cancel`; il task dovrebbe quindi controllare `IsCancellationRequested`. Altrimenti l'operazione restituita riflette l'esito del task, con una copia dell'eventuale eccezione. `ADispatchMode` vale sia per l'operazione restituita sia per l'operazione del task. Allo scadere del timeout, i gestori `OnCancelled` del task partono da un thread del pool; se il main thread non elabora le callback `Synchronize`, usare `dmInline` o `dmQueue` |
| `Delay(AMilliseconds, ADispatchMode = dmSynchronize): IAsyncOperation` | Si completa dopo il ritardo indicato. Con `INFINITE` non si completa mai da sola. Una chiamata a `Cancel` prima del completamento ha sempre la precedenza e termina l'operazione come Cancelled |
| `CreateCancellationTokenWithTimeout(ATimeoutMs, ADispatchMode = dmSynchronize)` | Crea un `Delay` da usare come token di timeout. Per eliminarne il timer in anticipo, annullare il token |
| `LinkCancellationToken(AOperation, AToken)` | Chiama `AOperation.Cancel` quando `AToken` si completa (scade). Annullare il token non ha effetto sull'operazione collegata. Il collegamento viene rimosso quando una delle due operazioni termina; il token non viene annullato, perché altre operazioni potrebbero dipendere ancora da esso. Se `AOperation` è già conclusa, non succede nulla |
| `PendingTimerCount: Integer` | Numero di timer attualmente in sospeso nel thread timer (per diagnostica) |
| `JitterRandom: UInt64` | Restituisce un valore casuale per il jitter dei retry, lo stesso usato da `ExponentialJitter`. Thread-safe, con un seme per processo e indipendente da `RandSeed`. Non adatto a usi crittografici |

<!-- snippet ver=3.0 kind=body ctx=async -->
```delphi
var LOperation := TAsyncCore.RunWithTimeout<string>(
  function(const AOperation: IAsyncOperation): string
  begin
    while not AOperation.IsCancellationRequested do
      Sleep(50); // lavoro lungo, con controllo dell'annullamento
    raise EAsyncCancelException.Create;
  end, 2000, TAsyncCallbackDispatchMode.dmInline);
try
  LOperation.WaitForResult;
except
  on E: EAsyncTimeoutException do
    Writeln(E.Message); // Operation timed out after 2000 ms
end;

// Si completa dopo 1 s, callback su un thread del pool
TAsyncCore.Delay(1000, TAsyncCallbackDispatchMode.dmInline).OnCompletion(
  procedure
  begin
    Writeln('One second later');
  end);
```

Per applicare un timeout a qualsiasi operazione, si crea un token di timeout e lo si collega all'operazione:

<!-- snippet ver=3.0 kind=body ctx=async -->
```delphi
var LOperation := TAsyncCore.Run(
  procedure(const AOperation: IAsyncOperation)
  begin
    while not AOperation.IsCancellationRequested do
      Sleep(50);
  end);
var LToken := TAsyncCore.CreateCancellationTokenWithTimeout(10000, TAsyncCallbackDispatchMode.dmInline);
TAsyncCore.LinkCancellationToken(LOperation, LToken); // Cancel dopo 10 s
```

## Eccezioni

| Classe | Sollevata da |
|-------|-----------|
| `EAsyncException` | Classe base delle eccezioni. Sollevata anche da `Set*` su una completion source già completata, da un'operazione completata senza risultato e da `WhenAny` senza operazioni |
| `EAsyncCancelException` | Sollevata da `WaitForResult` su un'operazione annullata (`Asynchronous operation was cancelled`). Va sollevata all'interno di un task per terminare l'operazione come Cancelled |
| `EAsyncTimeoutException` | Sollevata quando un'attesa va in timeout (`Operation timed out`) o da `RunWithTimeout` (`Operation timed out after N ms`) |

## Thread safety e ciclo di vita

- Le operazioni e le completion source sono thread-safe, le promise no: una promise va configurata su un solo thread prima di chiamare `Run`.
- Le operazioni sono esposte tramite interfacce. Un task in esecuzione mantiene un riferimento alla propria operazione, quindi il chiamante può rilasciare il proprio senza rischi. Le callback registrate su un'operazione vengono rilasciate quando l'operazione termina.
- `OnUnhandledError`, `RegisterExceptionCloner` e `ThreadPool` agiscono sull'intera libreria: vanno configurati all'avvio.
- `TAsyncOperationController` e `TAsyncOperationController<T>` implementano le interfacce delle operazioni. Le sottoclassi possono completare le proprie operazioni tramite i metodi protected `TrySetResult`, `TryComplete` e `SignalCompletion`. `TAsyncCorePromise<T>`, `TAsyncCoreVoidPromise` e `TAsyncRetryOperation<T>` sono classi di implementazione: invece di istanziarle direttamente, usare `TAsyncCore`.

### Fine del programma

In un EXE, la RTL attende i task del thread pool ancora in corso dopo che Async.Core è stata finalizzata. Questi task, come qualsiasi altro thread che sopravvive alla unit, possono ancora chiamarne i metodi. Durante la finalizzazione, Async.Core attende fino a 3 secondi i thread che stanno accedendo all'infrastruttura dei timer o al registro dei cloner delle eccezioni, prima di rilasciare queste risorse. Una volta chiusa la unit, valgono le seguenti regole:

- I timer in sospeso non scattano mai. Un `Delay`, un token di timeout o un'operazione `RunWithRetry` in attesa del tentativo successivo termina come `Cancelled`, rilasciando i thread che lo attendono. In particolare, un task in attesa senza limiti di tempo può riprendere, e la RTL può così completare la chiusura dell'applicazione. Non viene chiamata nessuna callback: né `OnCompletion`, `OnCancelled` o `OnError`, né le continuazioni usate da `ContinueWith`, `WhenAll`, `WhenAny`, `FromOperation` e `LinkCancellationToken`, che quindi non si completano più. Il codice utente non deve essere eseguito durante la finalizzazione o sotto il loader lock di una DLL in fase di scaricamento. Il task associato a un `RunWithRetry` in sospeso viene rilasciato. Per `RunWithTimeout` viene scartato solo il timer; l'operazione si completa quando termina il suo task. Se l'applicazione si basa su queste callback, occorre fare in modo che le operazioni terminino prima della chiusura.
- Le chiamate successive a `Delay` e `CreateCancellationTokenWithTimeout` restituiscono un'operazione già `Cancelled`. Se un tentativo di `RunWithRetry` fallisce, l'operazione termina come `Faulted` con quell'eccezione, senza altri tentativi. `RunWithTimeout` esegue il task senza applicare il timeout.
- Nel copiare un'eccezione, `GetException`, `WaitForResult` e `WaitForCompletion` conservano solo la classe, il messaggio e `HelpContext`, perché i cloner non sono più disponibili. `RegisterExceptionCloner` non ha effetto e `PendingTimerCount` restituisce `0`.
- Se un thread non esce da una di queste chiamate entro 3 secondi, le risorse coinvolte restano allocate. Può succedere quando l'host di una DLL termina senza chiamare `FreeLibrary`: il sistema potrebbe aver già terminato i thread della DLL mentre erano dentro queste chiamate. La finalizzazione ferma il thread timer e prosegue senza attendere più di 1 secondo un lock che uno di questi thread potrebbe tenere, così la chiusura non resta bloccata in quel punto.

Le altre unit della libreria che mantengono uno stato globale seguono lo stesso schema di chiusura: tra queste i provider JWKS condivisi, la cache della discovery, la factory dei client HTTP, il registro dell'app redirect, `OpenURLHandler`, i provider utente di DMVC, il validatore della gestione utenti e il loader di OpenSSL. La finalizzazione attende le chiamate già in corso, mentre quelle successive trovano la unit chiusa (il CHANGELOG della 3.1.0 documenta il comportamento di ogni unit). Per coordinare la chiusura, queste unit usano `TIAM4DUnitGate` (`IAMClient4D.Common.UnitGate`). Async.Core ha una propria implementazione della stessa logica, per continuare a dipendere solo dalla RTL.

### Esecuzione in una DLL

Tutti i task avviati da Async.Core e da IAMClient4D, compresi il login, le callback del server locale e gli aggiornamenti del JWKS in background, girano su `TAsyncCore.ThreadPool`. Se questa proprietà è `nil` (il valore predefinito), usano invece `TThreadPool.Default`.

Quando una DLL viene scaricata (`DLL_PROCESS_DETACH`, sotto il loader lock), la RTL non può attendere che i thread del pool predefinito finiscano: li termina invece con `TerminateThread`, lasciando allocati i loro oggetti. Il report dei leak di una DLL può quindi includere oggetti come `TQueueWorkerThread`, `TWorkStealingQueue` e `TLightweightEvent`.

Poiché il pool predefinito non si può liberare dall'esterno, una DLL che usa la libreria dovrebbe fornire un proprio thread pool e rilasciarlo prima che l'host chiami `FreeLibrary`. Se chiamato al di fuori della sequenza di scaricamento della DLL, `TThreadPool.Destroy` può attendere che i suoi thread finiscano.

| Membro | Descrizione |
|--------|-------------|
| `class property ThreadPool: TThreadPool` | Thread pool usato dai task della libreria. `nil` seleziona `TThreadPool.Default`. La libreria non libera mai il pool configurato |
| `RunTask(AProc): ITask` | Esegue `AProc` su `ThreadPool` o, se non ne è configurato uno, sul pool predefinito. Tutti i task della libreria vengono avviati con questo metodo |

L'esempio seguente mostra come inizializzare e rilasciare il thread pool di una DLL, con funzioni che l'host chiama dopo `LoadLibrary` e prima di `FreeLibrary`:

<!-- snippet ver=3.0 kind=decl ctx=async uses=System.Threading -->
```delphi
var
  GPool: TThreadPool;

// Avvio della DLL, prima di qualsiasi operazione
procedure InitLibrary;
begin
  GPool := TThreadPool.Create;
  TAsyncCore.ThreadPool := GPool;
end;

// Prima di FreeLibrary: liberare prima i client (un client Keycloak ferma il proprio server di callback e
// attende lo scambio del codice in corso), lasciar terminare ogni operazione, poi rilasciare il pool
procedure BeforeUnload;
begin
  TAsyncCore.ThreadPool := nil;
  FreeAndNil(GPool);
end;
```

- Assegnare `ThreadPool` prima di avviare la prima operazione e riportarlo a `nil` solo quando tutte le operazioni sono terminate. La proprietà viene letta una volta per task, senza lock, quindi il pool deve restare in vita per tutta la durata di ogni task avviato su di esso.
- Rilasciare il pool solo quando non resta più lavoro da fare. `TThreadPool.Destroy` attende i thread che stanno eseguendo dei task, ma i task in coda non verranno mai eseguiti: le loro operazioni non si completerebbero mai e chi le attende resterebbe bloccato per sempre.
- Verificare che `PendingTimerCount` sia `0`. Se un timer scatta dopo `ThreadPool := nil`, il suo lavoro finisce di nuovo nel pool predefinito. Prima di rilasciare il pool, annullare i ritardi e i token di timeout ancora in sospeso.
- Il thread timer è separato dal thread pool. Durante lo scaricamento della DLL, la finalizzazione di Async.Core gli fa lasciare il ciclo ed entrare in attesa prima di terminarlo, senza risorse allocate né lock tenuti da quel thread. Il thread timer viene creato solo alla prima richiesta di un `Delay`, di un `RunWithTimeout`, di un'attesa di `RunWithRetry` o di un token di timeout; IAMClient4D stesso non usa nessuno di questi.
- In una DLL, il primo timer attende l'avvio del thread timer, in modo che il thread sia in esecuzione quando la DLL viene scaricata. Di norma l'attesa è breve, ma dura 1 secondo se il chiamante tiene il loader lock, come accade quando un timer viene avviato durante l'inizializzazione della DLL: in quel caso il thread non può partire finché la DLL non ha finito di caricarsi.
- I test di `tests/Async/DllUnload` caricano una DLL, eseguono dei task, una continuazione e un `Delay`, poi la scaricano. Se il pool personalizzato viene rilasciato per primo, il report dei leak della DLL è vuoto; con il pool predefinito vengono segnalati dei leak. Un host che termina senza chiamare `FreeLibrary` si chiude con la stessa rapidità di uno che scarica esplicitamente la DLL. In 400 scaricamenti eseguiti subito dopo la creazione del primo timer, e in un caricamento della DLL fallito dopo l'avvio di un timer, non si verificano blocchi. Anche un host che termina mentre i thread della DLL sono ancora dentro Async.Core completa la finalizzazione.
