
export interface OperatorFunction<T, R> {
    (source: T): R;
}

export interface Observable<T> {
    pipe<R>(op1: OperatorFunction<T, R> | OperatorFunction<T, R>): Observable<R>
    pipe<A, B>(op1: OperatorFunction<T, A>, op2: OperatorFunction<A, B>): Observable<B>;
    pipe<A, B, C>(op1: OperatorFunction<T, A>, op2: OperatorFunction<A, B>, op3: OperatorFunction<B, C>): Observable<C>;
    pipe<A, B, C, D>(op1: OperatorFunction<T, A>, op2: OperatorFunction<A, B>, op3: OperatorFunction<B, C>, op4: OperatorFunction<C, D>): Observable<D>;
    pipe<A, B, C, D, E>(op1: OperatorFunction<T, A>, op2: OperatorFunction<A, B>, op3: OperatorFunction<B, C>, op4: OperatorFunction<C, D>, op5: OperatorFunction<D, E>): Observable<E>;
    subscribe(
        next?: (value: T) => void,
        error?: (error: any) => void,
        complete?: () => void
    ): any;
    toPromise(): Promise<T>;
}

type AjaxOptions = {
    url: string;
    method?: string;
    headers?: { [key: string]: string };
    body?: any;
    responseType?: "json" | "text" | "arraybuffer";
};

interface Ajax<T> {
    (e: AjaxOptions): Observable<{
        responseJSON: AjaxResponse<T>
    }>;
}

export type AjaxResponse<T> = {
    status: string;
    response: T;
}

export type AjaxResponseObservable<T> = Observable<AjaxResponse<T>>;

declare const ajax: Ajax<any>;
export default ajax;